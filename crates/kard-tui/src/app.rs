//! What the terminal client is between one key and the next: the
//! conversations, the groups, what is being typed, the connection, and the
//! settings screen.
//!
//! Nothing here draws or reads a terminal. Keys arrive as crossterm's
//! [`KeyEvent`]s and what comes out is the state that `ui` draws, so that all
//! but the drawing is tested without one.
//!
//! Messages are kept in memory and nowhere else: when kard-tui leaves, they
//! are gone. Who is talked to, the buddies and the groups, is the settings
//! file's, and stays. At most [`MAX_CONVERSATIONS`] conversations are kept and
//! [`MAX_MESSAGES`] messages in each, so that whoever can reach the relay
//! cannot make this grow without end.
//!
//! What a group is, is this client's and its members': a list of buddies, and
//! a line at the top of each message saying which group it is for ([`note`]).
//! The protocol has no groups, and nothing on the wire checks that line. That
//! a message went to others as well, or holds the words of someone else, is
//! its sender's word just the same.

use std::path::Path;
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use kard_client::display::{id_prefix, printable};
use kard_client::{Again, Event, NotSent, Outcome, keyfile};
use kard_core::{IdentityId, MAX_CONTENT_LEN, PublicIdentity, RelayEndpoint, identity_id};

use crate::config::{
    Field, Group as GroupFile, MAX_BUDDIES, MAX_GROUP_MEMBERS, MAX_GROUPS, Settings,
};
use crate::note::{CODE, Forwarded, Group as GroupSaid, Note, Other};

/// The most conversations kept at once: one for each buddy.
pub const MAX_CONVERSATIONS: usize = MAX_BUDDIES;
/// The most messages kept in a conversation; the oldest go first.
pub const MAX_MESSAGES: usize = 500;
/// The most that can be scrolled up above the newest line.
pub const MAX_SCROLLED: usize = 2000;
/// Lines that PageUp and PageDown move.
const PAGE: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Chat,
    Settings,
    /// Adding a buddy from a public identity file.
    Add,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Focus {
    #[default]
    Conversations,
    Message,
}

/// Where the connection stands with the relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Connection {
    /// There is no session: nothing is configured, or it could not be started.
    Off,
    /// A session is trying the relay.
    Trying,
    Up,
    /// The relay could not be reached, or the connection was lost. The
    /// session tries again at `retry_at`; `None` means it gave up, `reason`
    /// saying why.
    Down {
        reason: String,
        retry_at: Option<Instant>,
    },
}

impl Connection {
    /// What the title says of it: a dot and a word, then what else there is
    /// to say, as "retrying in 3 s · could not connect: timed out" is.
    pub fn words(&self) -> (String, Option<String>) {
        match self {
            Self::Off => ("● Not configured".to_owned(), None),
            Self::Trying => ("● Connecting".to_owned(), None),
            Self::Up => ("● Online".to_owned(), None),
            Self::Down {
                reason,
                retry_at: Some(at),
            } => {
                let left = at.saturating_duration_since(Instant::now());
                let left = u64::try_from(left.as_millis())
                    .unwrap_or(u64::MAX)
                    .div_ceil(1000);
                (
                    "● Offline".to_owned(),
                    Some(format!("retrying in {left} s · {reason}")),
                )
            }
            Self::Down {
                reason,
                retry_at: None,
            } => (
                "● Offline".to_owned(),
                Some(format!("not retrying · {reason}")),
            ),
        }
    }
}

/// What became of a message of this client's. None of it says that anyone read
/// the message: `Forwarded` is the relay's claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Forwarded,
    Unreachable,
    Congested,
    Unknown,
    /// The connection ended while the relay had the message. It is not resent.
    Failed(String),
    /// It never left.
    NotSent(String),
}

impl Status {
    /// What is shown after the message: a mark of what kind of answer it is,
    /// then what became of it, the two kept on one row by the space between
    /// them. The keys (F1) say what the marks are: a tick is the relay's claim,
    /// never proof that anyone read the message.
    pub fn text(&self) -> String {
        match self {
            Self::Forwarded => "✓".to_owned(),
            Self::Unreachable => {
                "✗\u{a0}not forwarded: no one is connected as this identity".to_owned()
            }
            Self::Congested => "✗\u{a0}not forwarded: a relay limit was reached".to_owned(),
            Self::Unknown => {
                "?\u{a0}unknown: the relay did not answer; it may have been delivered".to_owned()
            }
            Self::Failed(why) => format!("?\u{a0}{why}; not resent"),
            Self::NotSent(why) => format!("✗\u{a0}{why}"),
        }
    }

    fn of(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Forwarded => Self::Forwarded,
            Outcome::Unreachable => Self::Unreachable,
            Outcome::Congested => Self::Congested,
            Outcome::Unknown => Self::Unknown,
            Outcome::Failed(error) => Self::Failed(error.to_string()),
        }
    }

    fn not_sent(why: NotSent) -> Self {
        Self::NotSent(match why {
            NotSent::NotConnected => "not sent: not connected".to_owned(),
            NotSent::TooLarge { len } => {
                format!("not sent: the message is {len} bytes, and the limit is {MAX_CONTENT_LEN}")
            }
            NotSent::Sealing(error) => format!("not sent: {error}"),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Received,
    /// Handed to the session, which will say what became of it under `tag`.
    Sending {
        tag: u64,
    },
    Sent(Status),
}

impl State {
    /// What is shown after a message of this client's.
    pub fn text(&self) -> String {
        match self {
            Self::Received => String::new(),
            Self::Sending { .. } => "…\u{a0}sending".to_owned(),
            Self::Sent(status) => status.text(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub mine: bool,
    /// Made printable already: it is shown as it is.
    pub text: String,
    pub state: State,
    /// When it came, among all the messages there are.
    pub at: u64,
    /// Local time when this client queued or received the message.
    pub time: String,
    /// What it says of itself: for one that came, whose words these are and
    /// who else it went to, as its sender says; for one from here that went to
    /// others as well, who they were. Nothing for a plain message.
    pub note: Note,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    pub id: IdentityId,
    /// Who messages here are sealed for.
    pub public: PublicIdentity,
    /// What the buddy is called, when they are one: until then it is whoever
    /// signed what it sent.
    pub name: Option<String>,
    pub messages: Vec<Message>,
    /// Messages that arrived while this conversation was not chosen.
    pub unread: usize,
}

impl Conversation {
    /// Whether this buddy is in the settings: until then it is whoever signed
    /// what it sent.
    pub fn confirmed(&self) -> bool {
        self.name.is_some()
    }

    /// What the list and the title call it: the nickname and the prefix, or
    /// the prefix alone when nobody has vouched for it.
    pub fn label(&self) -> String {
        let prefix = id_prefix(&self.id);
        match &self.name {
            Some(name) => format!("{name} {prefix}"),
            None => format!("unconfirmed {prefix}"),
        }
    }
}

/// A group as it is talked to: which buddies are in it. A message to it is
/// sealed for each of them and sent on its own, saying which group it is for;
/// what a member sends for it is shown here, and not in their own
/// conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupChat {
    pub name: String,
    /// Who a message here goes to.
    pub members: Vec<IdentityId>,
    /// Whether the settings file has this group. One it does not was told of
    /// by a member's message: it is here for this session, and F4 keeps it.
    pub kept: bool,
    /// Who members said are in it, as the settings file does not have them:
    /// said so in the title, and taken in by F4.
    pub told: Vec<IdentityId>,
    /// What was said here while this group was not chosen.
    pub unread: usize,
    /// What was said here, in the order it was said.
    pub log: Vec<GroupLine>,
}

/// One line of what a group shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupLine {
    /// What a member sent for this group.
    Said {
        at: u64,
        time: String,
        from: IdentityId,
        text: String,
        /// What else it said of itself: whose words these are, who else it
        /// went to.
        note: Note,
    },
    /// What went from here, sealed for each member: what became of each copy.
    Sent {
        at: u64,
        time: String,
        text: String,
        to: Vec<(IdentityId, State)>,
        /// Who else it went to, as this client calls them: `bob`, `# work`.
        cc: Vec<String>,
        /// Whose words it holds, where they are someone else's, as it said.
        from: Option<Forwarded>,
    },
}

/// A row of the list: a group by name, or a conversation by who it is with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Group(String),
    Talk(IdentityId),
}

/// The message being passed on: whose words it holds, and what they were.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    /// `None` for the words of this client's own.
    pub from: Option<Forwarded>,
    pub text: String,
}

/// A message being passed on to someone else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passing {
    /// How far back from the newest the one being looked at is: the newest is
    /// 0.
    pub back: usize,
    /// The one chosen to pass on. Until one is, the messages are looked
    /// over; from then on, whom it goes to is chosen in the list.
    pub quote: Option<Quote>,
}

/// One line of what is shown where the choice is: what was said, by whom, and
/// what is said around it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said<'a> {
    pub mine: bool,
    pub time: &'a str,
    /// The display name of the sender.
    pub who: String,
    /// Where that member comes in the group: their name is shown in the
    /// colour of that place.
    pub tone: usize,
    pub text: &'a str,
    /// What became of this client's own, once something did.
    pub after: String,
    /// Said over the text, on a row of its own: whose words these are, where
    /// they are someone else's.
    pub over: Option<String>,
    /// Said under it: who else it went to.
    pub under: Option<String>,
}

/// A line being typed, and where in it the cursor is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Input {
    pub text: String,
    /// Where the cursor is, in bytes.
    pub at: usize,
}

impl Input {
    pub fn clear(&mut self) {
        self.text.clear();
        self.at = 0;
    }

    /// Puts `typed` in at the cursor. This is one line: a line break becomes a
    /// space, and nothing else that a terminal would act on is taken. What
    /// comes before a line feed is not a line break of its own.
    pub fn insert(&mut self, typed: &str) {
        let mut units = typed.chars().peekable();
        let mut taken = String::with_capacity(typed.len());
        while let Some(unit) = units.next() {
            match unit {
                '\r' => {
                    taken.push(' ');
                    if units.peek() == Some(&'\n') {
                        units.next();
                    }
                }
                '\n' => taken.push(' '),
                unit if unit < ' ' || unit == '\u{7f}' => {}
                unit => taken.push(unit),
            }
        }
        self.at = self.at.min(self.text.len());
        self.text.insert_str(self.at, &taken);
        self.at += taken.len();
    }

    pub fn backspace(&mut self) {
        let before = self.text.get(..self.at).unwrap_or("");
        if let Some((at, _)) = before.char_indices().next_back() {
            self.text.drain(at..self.at);
            self.at = at;
        }
    }

    pub fn delete(&mut self) {
        let after = self.text.get(self.at..).unwrap_or("");
        if let Some(gone) = after.chars().next().map(char::len_utf8) {
            self.text.drain(self.at..self.at + gone);
        }
    }

    pub fn left(&mut self) {
        let before = self.text.get(..self.at).unwrap_or("");
        if let Some((at, _)) = before.char_indices().next_back() {
            self.at = at;
        }
    }

    pub fn right(&mut self) {
        let after = self.text.get(self.at..).unwrap_or("");
        if let Some(gone) = after.chars().next().map(char::len_utf8) {
            self.at += gone;
        }
    }

    pub fn home(&mut self) {
        self.at = 0;
    }

    pub fn end(&mut self) {
        self.at = self.text.len();
    }

    /// The text before the cursor, and the rest.
    pub fn parts(&self) -> (&str, &str) {
        self.text.split_at(self.at.min(self.text.len()))
    }

    /// What a key does to it. `false` when the key is not one it takes.
    pub fn on_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char(unit) if typed(key.modifiers) => self.insert(&unit.to_string()),
            KeyCode::Backspace => self.backspace(),
            KeyCode::Delete => self.delete(),
            KeyCode::Left => self.left(),
            KeyCode::Right => self.right(),
            KeyCode::Home => self.home(),
            KeyCode::End => self.end(),
            _ => return false,
        }
        true
    }
}

/// Whether a key is a character being typed, as opposed to a shortcut. What a
/// keyboard layout calls AltGr reaches here as Ctrl+Alt.
fn typed(modifiers: KeyModifiers) -> bool {
    modifiers == KeyModifiers::NONE
        || modifiers == KeyModifiers::SHIFT
        || modifiers == KeyModifiers::ALT
        || modifiers == (KeyModifiers::CONTROL | KeyModifiers::ALT)
}

/// A message to hand to the session. [`App::on_key`] gives it back, and
/// whoever runs the session hands it over, or says it could not.
#[derive(Debug)]
pub struct Outgoing {
    pub public: PublicIdentity,
    pub text: String,
    pub tag: u64,
}

/// What a field of the settings screen shows: the text before the cursor,
/// the one character under it, and the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub before: String,
    pub at: String,
    pub after: String,
}

pub struct App {
    /// What is saved, and what a connection is made from. The buddies and the
    /// groups in it are what is here: adding or forgetting one writes it.
    pub settings: Settings,
    settings_file: std::path::PathBuf,
    /// What the settings screen shows, until it is saved.
    pub form: Settings,
    pub screen: Screen,
    pub focus: Focus,
    /// The settings screen's chosen field.
    pub field: Field,
    /// Whether the chosen field is being typed into.
    pub editing: bool,
    form_cursor: usize,
    /// Why the settings on the screen were not saved.
    pub problem: Option<String>,
    pub help: bool,
    /// One for each buddy, and for whoever else has signed something that
    /// came.
    pub conversations: Vec<Conversation>,
    /// The chosen conversation, if one is.
    pub chosen: Option<usize>,
    /// The groups, in the settings' order.
    pub groups: Vec<GroupChat>,
    /// The chosen group, if one is: then no conversation is.
    pub group_chosen: Option<usize>,
    /// Rows marked in the list, to send one message to them and the chosen
    /// one.
    pub marked: Vec<Target>,
    /// A message being passed on.
    pub passing: Option<Passing>,
    /// Groups told of by their members and forgotten with d: they are not
    /// taken in again this session.
    left: Vec<String>,
    pub input: Input,
    pub command: Option<Input>,
    completion: Option<(Vec<String>, usize)>,
    pub add: Input,
    pub link: Connection,
    /// This client's fingerprint prefix, once its key has been read.
    pub me: String,
    /// The whole fingerprint, for the help: a fingerprint is compared whole.
    pub me_whole: String,
    /// What the title calls this identity: what the settings say, or else the
    /// name of the key file.
    pub me_name: Option<String>,
    /// The last thing worth a line of its own.
    pub notice: Option<String>,
    /// How far above the newest line the messages are scrolled.
    pub scrolled: usize,
    pub quit: bool,
    /// Set when `settings` changed and a connection is to be made from them.
    pub reconnect: bool,
    /// Messages from senders there was no room for, since the last word about it.
    ignored: usize,
    next_tag: u64,
    next_at: u64,
}

impl App {
    pub fn new(settings: Settings, settings_file: std::path::PathBuf) -> Self {
        let mut buddies = Vec::new();
        let mut made = Self {
            settings,
            settings_file,
            form: Settings::default(),
            screen: Screen::Chat,
            focus: Focus::Conversations,
            field: Field::Relay,
            editing: false,
            form_cursor: 0,
            problem: None,
            help: false,
            conversations: Vec::new(),
            chosen: None,
            groups: Vec::new(),
            group_chosen: None,
            marked: Vec::new(),
            passing: None,
            left: Vec::new(),
            input: Input::default(),
            command: None,
            completion: None,
            add: Input::default(),
            link: Connection::Off,
            me: String::new(),
            me_whole: String::new(),
            me_name: None,
            notice: None,
            scrolled: 0,
            quit: false,
            reconnect: false,
            ignored: 0,
            next_tag: 0,
            next_at: 0,
        };
        for buddy in &made.settings.buddies {
            buddies.push((buddy.name.clone(), buddy.public.clone()));
        }
        for (name, public) in buddies {
            made.talk_to(name, public);
        }
        made.follow_groups();
        // What the file has is chosen from the start: the first group, or else
        // the first buddy.
        if made.places() > 0 {
            made.choose_place(0);
        }
        made
    }

    /// A conversation with `public`, called `name`, where one was or at the
    /// end. What is saved says who is a buddy; this is what is talked to.
    fn talk_to(&mut self, name: String, public: PublicIdentity) -> Option<usize> {
        let id = identity_id(&public);
        if let Some(at) = self.conversation(&id) {
            if let Some(conversation) = self.conversations.get_mut(at) {
                conversation.public = public;
                conversation.name = Some(name);
            }
            return Some(at);
        }
        if self.conversations.len() >= MAX_CONVERSATIONS {
            return None;
        }
        self.conversations.push(Conversation {
            id,
            public,
            name: Some(name),
            messages: Vec::new(),
            unread: 0,
        });
        Some(self.conversations.len() - 1)
    }

    /// Makes the groups as the settings have them, keeping what was said in
    /// each and what is unread. A group the settings do not have, told of by
    /// its members, stays for this session.
    fn follow_groups(&mut self) {
        let mut before = std::mem::take(&mut self.groups);
        let mut groups = Vec::with_capacity(before.len());
        for group in &self.settings.groups {
            let members: Vec<IdentityId> = group
                .members
                .iter()
                .filter_map(|member| {
                    let buddy = self
                        .settings
                        .buddies
                        .iter()
                        .find(|buddy| &buddy.name == member)?;
                    Some(identity_id(&buddy.public))
                })
                .collect();
            let at = before.iter().position(|old| old.name == group.name);
            groups.push(match at.map(|at| before.swap_remove(at)) {
                Some(old) => GroupChat {
                    name: group.name.clone(),
                    // What members said is in the file now, or is no buddy's.
                    told: old
                        .told
                        .into_iter()
                        .filter(|id| self.nick(id).is_some() && !members.contains(id))
                        .collect(),
                    members,
                    kept: true,
                    unread: old.unread,
                    log: old.log,
                },
                None => GroupChat {
                    name: group.name.clone(),
                    members,
                    kept: true,
                    told: Vec::new(),
                    unread: 0,
                    log: Vec::new(),
                },
            });
        }
        // What is left was told of by its members, and stays for this session:
        // without whoever is no buddy, and not at all with nobody left in it.
        // What the file no longer has is gone.
        before.retain(|group| !group.kept);
        for mut group in before {
            group.members.retain(|id| self.nick(id).is_some());
            group.told.retain(|id| self.nick(id).is_some());
            if !group.members.is_empty() {
                groups.push(group);
            }
        }
        self.groups = groups;
        if let Some(at) = self.group_chosen
            && at >= self.groups.len()
        {
            self.group_chosen = None;
        }
        self.tidy_marks();
    }

    /// Drops what was marked to send to as well where there is no such row now.
    fn tidy_marks(&mut self) {
        let marked = std::mem::take(&mut self.marked);
        self.marked = marked
            .into_iter()
            .filter(|target| match target {
                Target::Group(name) => self.groups.iter().any(|group| group.name == *name),
                Target::Talk(id) => self.conversations.iter().any(|talk| talk.id == *id),
            })
            .collect();
    }

    /// Says something worth a line of its own, made printable.
    pub fn say(&mut self, what: impl AsRef<str>) {
        self.notice = Some(printable(what.as_ref().as_bytes()));
    }

    /// The proxy the connection goes through, as it is written; `None` when
    /// there is not one, or when what was set is not one.
    pub fn proxy_text(&self) -> Option<String> {
        self.settings
            .proxy()
            .ok()
            .flatten()
            .map(|proxy| proxy.to_string())
    }

    /// The chosen conversation, if one is.
    pub fn chosen_conversation(&self) -> Option<&Conversation> {
        self.conversations.get(self.chosen_index()?)
    }

    /// The chosen group, if one is.
    pub fn chosen_group(&self) -> Option<&GroupChat> {
        self.groups.get(self.group_chosen?)
    }

    /// Where the chosen one is in the list, which shows the groups and then
    /// the conversations.
    pub fn chosen_place(&self) -> Option<usize> {
        match (self.group_chosen, self.chosen_index()) {
            (Some(group), _) => Some(group),
            (None, Some(at)) => Some(self.groups.len() + at),
            (None, None) => None,
        }
    }

    /// How many the list shows.
    pub fn places(&self) -> usize {
        self.groups.len() + self.conversations.len()
    }

    /// The row at `place` in the list.
    pub fn target_at(&self, place: usize) -> Option<Target> {
        match place.checked_sub(self.groups.len()) {
            None => self
                .groups
                .get(place)
                .map(|group| Target::Group(group.name.clone())),
            Some(at) => self.conversations.get(at).map(|talk| Target::Talk(talk.id)),
        }
    }

    /// Whether the row at `place` is marked, to be sent to with the rest.
    pub fn marked_at(&self, place: usize) -> bool {
        self.target_at(place)
            .is_some_and(|target| self.marked.contains(&target))
    }

    /// The chosen row.
    fn target_of_choice(&self) -> Option<Target> {
        self.chosen_place().and_then(|place| self.target_at(place))
    }

    /// What was said in the group at `at`, in the order it was said.
    pub fn group_said(&self, at: usize) -> Vec<Said<'_>> {
        let Some(group) = self.groups.get(at) else {
            return Vec::new();
        };
        group
            .log
            .iter()
            .map(|line| match line {
                GroupLine::Said {
                    time,
                    from,
                    text,
                    note,
                    ..
                } => {
                    let who = self.named(from);
                    Said {
                        mine: false,
                        time,
                        tone: group
                            .members
                            .iter()
                            .position(|member| member == from)
                            .unwrap_or(0),
                        over: self.over(note.forwarded.as_ref(), Some(&who)),
                        who,
                        text,
                        after: String::new(),
                        under: self.under(note),
                    }
                }
                GroupLine::Sent {
                    time,
                    text,
                    to,
                    cc,
                    from,
                    ..
                } => Said {
                    mine: true,
                    time,
                    who: self.me_name.as_deref().unwrap_or("me").to_owned(),
                    tone: 0,
                    text,
                    after: group_status(to),
                    over: self.over(from.as_ref(), None),
                    under: (!cc.is_empty()).then(|| format!("cc {}", cc.join(", "))),
                },
            })
            .collect()
    }

    /// What was said in the conversation at `at`, in the order it was said.
    pub fn talk_said(&self, at: usize) -> Vec<Said<'_>> {
        let Some(talk) = self.conversations.get(at) else {
            return Vec::new();
        };
        let by = self.named(&talk.id);
        talk.messages
            .iter()
            .map(|message| Said {
                mine: message.mine,
                time: &message.time,
                who: if message.mine {
                    self.me_name.as_deref().unwrap_or("me").to_owned()
                } else {
                    by.clone()
                },
                tone: 0,
                text: &message.text,
                after: if message.mine {
                    message.state.text()
                } else {
                    String::new()
                },
                over: self
                    .over(
                        message.note.forwarded.as_ref(),
                        (!message.mine).then_some(by.as_str()),
                    )
                    .or_else(|| self.claimed(&message.note)),
                under: self.under(&message.note),
            })
            .collect()
    }

    /// What is shown where the choice is.
    pub fn chosen_said(&self) -> Vec<Said<'_>> {
        match (self.group_chosen, self.chosen_index()) {
            (Some(at), _) => self.group_said(at),
            (None, Some(at)) => self.talk_said(at),
            (None, None) => Vec::new(),
        }
    }

    /// How many messages are where the choice is.
    pub fn here(&self) -> usize {
        match (self.group_chosen, self.chosen_index()) {
            (Some(at), _) => self.groups.get(at).map_or(0, |group| group.log.len()),
            (None, Some(at)) => self
                .conversations
                .get(at)
                .map_or(0, |talk| talk.messages.len()),
            (None, None) => 0,
        }
    }

    /// The message `back` from the newest where the choice is, as it is shown.
    pub fn looked_at(&self, back: usize) -> Option<Said<'_>> {
        let said = self.chosen_said();
        said.get(said.len().checked_sub(1 + back)?).cloned()
    }

    /// This client's code: the first [`CODE`] of its fingerprint, or nothing
    /// before its key was read.
    fn code(&self) -> String {
        self.me_whole.get(..CODE).unwrap_or("").to_owned()
    }

    /// What the one with `id` is called here: their nickname where they are
    /// a buddy, and their code otherwise.
    pub fn named(&self, id: &IdentityId) -> String {
        let named = self
            .conversations
            .iter()
            .find(|talk| &talk.id == id)
            .and_then(|talk| talk.name.clone());
        named.unwrap_or_else(|| format!("?{}", id_prefix(id)))
    }

    /// What the one with `code` is called here: by their nickname where they
    /// are a buddy, and else by the code, with whatever name came with it.
    pub fn called(&self, code: &str, said: Option<&str>) -> String {
        let buddy = self
            .conversations
            .iter()
            .find(|talk| talk.confirmed() && id_prefix(&talk.id) == code && !code.is_empty());
        // The words of this client's own, passed on by another.
        if buddy.is_none() && !code.is_empty() && code == self.code() {
            return "me".to_owned();
        }
        match (buddy, said) {
            (Some(talk), _) => talk.name.clone().unwrap_or_default(),
            (None, Some(said)) => format!("?{code} ({said})"),
            (None, None) => format!("?{code}"),
        }
    }

    /// Who else a message went to, as this client calls them. This client's
    /// own is left out: the one reading is not told of itself.
    fn names(&self, cc: &[Other]) -> Vec<String> {
        let mine = self.code();
        cc.iter()
            .filter_map(|other| match other {
                Other::Code(code) => (*code != mine).then(|| self.called(code, None)),
                Other::Group(name) => Some(format!("# {name}")),
            })
            .collect()
    }

    /// The nickname of the buddy with `id`, if the settings have them.
    fn nick(&self, id: &IdentityId) -> Option<String> {
        self.settings
            .buddies
            .iter()
            .find(|buddy| identity_id(&buddy.public) == *id)
            .map(|buddy| buddy.name.clone())
    }

    /// The buddy whose code is `code`, if there is one.
    fn buddy_with_code(&self, code: &str) -> Option<IdentityId> {
        self.conversations
            .iter()
            .find(|talk| talk.confirmed() && !code.is_empty() && id_prefix(&talk.id) == code)
            .map(|talk| talk.id)
    }

    /// What is said over a message that holds the words of someone else: whose
    /// they are said to be, and that the sender says so.
    fn over(&self, forwarded: Option<&Forwarded>, by: Option<&str>) -> Option<String> {
        let forwarded = forwarded?;
        let mut said = format!(
            "forwarded from {}",
            self.called(&forwarded.code, forwarded.name.as_deref())
        );
        if let Some(group) = &forwarded.in_group {
            said.push_str(&format!(", in # {group}"));
        }
        if let Some(by) = by {
            said.push_str(&format!(" · {by}'s word"));
        }
        Some(said)
    }

    /// What is said under a message that went to others as well.
    fn under(&self, note: &Note) -> Option<String> {
        let others = self.names(&note.cc);
        (!others.is_empty()).then(|| format!("cc {}", others.join(", ")))
    }

    /// What is said over a message that said it was for a group, and is in no
    /// group here: one forgotten for now, or that cannot be taken in.
    fn claimed(&self, note: &Note) -> Option<String> {
        let group = note.group.as_ref()?;
        Some(format!(
            "said for # {}: not taken in here",
            printable(group.name.as_bytes())
        ))
    }

    /// The relay as it is written in the settings.
    pub fn relay_text(&self) -> String {
        printable(self.settings.relay.as_bytes())
    }

    pub fn relay_label(&self) -> Option<String> {
        let relay = RelayEndpoint::parse(self.settings.relay.trim()).ok()?;
        let (_, address) = relay.as_str().split_once("://")?;
        let (authority, _) = address.split_once('/')?;
        let label = if authority.contains(':') || authority.parse::<std::net::Ipv4Addr>().is_ok() {
            authority
        } else {
            authority.split('.').next()?
        };
        Some(label.to_owned())
    }

    /// The members of the group at `at`, by name, as its title has them.
    pub fn group_names(&self, at: usize) -> Vec<String> {
        self.groups
            .get(at)
            .map(|group| {
                group
                    .members
                    .iter()
                    .map(|member| self.named(member))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Who members said are in the group at `at`, as the settings file does
    /// not have them: by name.
    pub fn group_told_names(&self, at: usize) -> Vec<String> {
        self.groups
            .get(at)
            .map(|group| group.told.iter().map(|member| self.named(member)).collect())
            .unwrap_or_default()
    }

    /// Opens the settings screen on what is saved, with `why` said when the
    /// settings could not be used.
    pub fn open_settings(&mut self, why: &str) {
        self.form = self.settings.clone();
        self.field = Field::Relay;
        self.editing = false;
        self.form_cursor = 0;
        self.problem = (!why.is_empty()).then(|| printable(why.as_bytes()));
        self.help = false;
        self.screen = Screen::Settings;
    }

    /// A session was started from the settings: it is trying the relay.
    pub fn on_session_started(&mut self, me: IdentityId) {
        self.me = id_prefix(&me);
        self.me_whole = me.to_hex();
        self.me_name = self
            .settings
            .name()
            .or_else(|| {
                self.settings.private_key.as_ref()?;
                self.settings_file
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .map(str::to_owned)
            })
            .map(|name| printable(name.as_bytes()))
            .filter(|name| !name.is_empty());
        self.link = Connection::Trying;
    }

    /// One key. The messages to hand to the session come back when one was
    /// typed and sent: one for the buddy, or one for each member of a group.
    pub fn on_key(&mut self, key: KeyEvent) -> Vec<Outgoing> {
        // Only presses and repeats: some terminals also report releases.
        if key.kind == KeyEventKind::Release {
            return Vec::new();
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return Vec::new();
        }
        if self.help {
            self.help = false;
            return Vec::new();
        }
        match self.screen {
            Screen::Chat => self.on_chat_key(key),
            Screen::Settings => {
                self.on_settings_key(key);
                Vec::new()
            }
            Screen::Add => {
                self.on_add_key(key);
                Vec::new()
            }
        }
    }

    /// What was pasted goes in where the cursor is.
    pub fn on_paste(&mut self, text: String) {
        if self.help {
            return;
        }
        match self.screen {
            Screen::Chat => {
                if let Some(command) = &mut self.command {
                    self.completion = None;
                    command.insert(&text);
                } else if self.focus == Focus::Message {
                    self.input.insert(&text);
                }
            }
            Screen::Add => self.add.insert(&text),
            Screen::Settings if self.editing => self.edit(&text),
            _ => {}
        }
    }

    /// The session could not take the message: it says so on the message.
    pub fn not_taken(&mut self, tag: u64) {
        self.answered(
            tag,
            State::Sent(Status::NotSent("not sent: not connected".to_owned())),
        );
    }

    /// The chosen conversation's place, if there is one.
    pub fn chosen_index(&self) -> Option<usize> {
        self.chosen.filter(|at| *at < self.conversations.len())
    }

    fn conversation(&self, id: &IdentityId) -> Option<usize> {
        self.conversations.iter().position(|talk| &talk.id == id)
    }

    fn choose(&mut self, at: usize) {
        self.group_chosen = None;
        self.chosen = Some(at);
        self.scrolled = 0;
        if let Some(conversation) = self.conversations.get_mut(at) {
            conversation.unread = 0;
        }
    }

    fn choose_group(&mut self, at: usize) {
        if self.groups.get(at).is_none() {
            return;
        }
        self.chosen = None;
        self.group_chosen = Some(at);
        self.scrolled = 0;
        if let Some(group) = self.groups.get_mut(at) {
            group.unread = 0;
        }
    }

    /// Chooses the group or the conversation at `place` in the list.
    fn choose_place(&mut self, place: usize) {
        match place.checked_sub(self.groups.len()) {
            None => self.choose_group(place),
            Some(at) => self.choose(at),
        }
    }

    fn on_chat_key(&mut self, key: KeyEvent) -> Vec<Outgoing> {
        if self.command.is_some() && key.code == KeyCode::Tab {
            self.complete_command();
            return Vec::new();
        }
        self.completion = None;
        if let Some(command) = &mut self.command {
            match key.code {
                KeyCode::Esc => self.command = None,
                KeyCode::Enter if key.modifiers == KeyModifiers::NONE => {
                    let text = std::mem::take(&mut command.text);
                    self.command = None;
                    return self.run_command(&text);
                }
                _ => {
                    command.on_key(key);
                }
            }
            return Vec::new();
        }
        let passing = self.passing.is_some();
        match key.code {
            KeyCode::F(1) => {
                self.help = true;
                return Vec::new();
            }
            KeyCode::F(2) => {
                self.passing = None;
                self.open_settings("");
                return Vec::new();
            }
            KeyCode::F(3) => {
                self.passing = None;
                self.open_add();
                return Vec::new();
            }
            KeyCode::PageUp if !passing => {
                self.scrolled = (self.scrolled + PAGE).min(MAX_SCROLLED);
                return Vec::new();
            }
            KeyCode::PageDown if !passing => {
                self.scrolled = self.scrolled.saturating_sub(PAGE);
                return Vec::new();
            }
            // Nothing is passed on after all.
            KeyCode::Esc if passing => {
                self.cancel_passing();
                return Vec::new();
            }
            _ => {}
        }
        let bare = key.modifiers == KeyModifiers::NONE || key.modifiers == KeyModifiers::SHIFT;
        match self.focus {
            Focus::Conversations => {
                // While a message is being looked for, Up and Down go through
                // the messages; from then on, through the list.
                let (looking, whom) = match &self.passing {
                    Some(Passing { quote: None, .. }) => (true, false),
                    Some(Passing { quote: Some(_), .. }) => (false, true),
                    None => (false, false),
                };
                match key.code {
                    KeyCode::Char(':') if bare && !passing => {
                        self.command = Some(Input::default());
                    }
                    KeyCode::Char('g') if bare && !passing => self.choose_place(0),
                    KeyCode::Char('G') if bare && !passing => {
                        self.choose_place(self.places().saturating_sub(1));
                    }
                    KeyCode::Up | KeyCode::Char('k') if bare => {
                        if looking {
                            self.look(false);
                        } else {
                            self.move_choice(false);
                        }
                    }
                    KeyCode::Down | KeyCode::Char('j') if bare => {
                        if looking {
                            self.look(true);
                        } else {
                            self.move_choice(true);
                        }
                    }
                    KeyCode::Enter if bare => match (looking, whom) {
                        (true, _) => self.pick(),
                        (false, true) => return self.pass_on(),
                        (false, false) => self.focus = Focus::Message,
                    },
                    KeyCode::Tab | KeyCode::Char('i') if bare && !passing => {
                        self.focus = Focus::Message;
                    }
                    KeyCode::Char(' ') if bare && !looking => self.mark(),
                    KeyCode::Delete | KeyCode::Char('d') if bare && !passing => self.forget(),
                    KeyCode::F(4) => self.keep_group(),
                    KeyCode::Char('f') if bare && !passing => self.start_passing(),
                    _ => {}
                }
            }
            Focus::Message => match key.code {
                KeyCode::Esc | KeyCode::Tab => self.focus = Focus::Conversations,
                KeyCode::Enter if key.modifiers == KeyModifiers::NONE => return self.send(),
                KeyCode::Char('u') if key.modifiers == KeyModifiers::CONTROL => self.input.clear(),
                _ => {
                    self.input.on_key(key);
                }
            },
        }
        Vec::new()
    }

    fn run_command(&mut self, text: &str) -> Vec<Outgoing> {
        let (name, argument) = text
            .trim()
            .split_once(char::is_whitespace)
            .unwrap_or((text.trim(), ""));
        let argument = argument.trim();
        match (name, argument) {
            ("", "") => {}
            ("q" | "quit", "") => self.quit = true,
            ("h" | "help", "") => self.help = true,
            ("settings", "") => self.open_settings(""),
            ("reload", "") => self.reload_address_book(),
            ("add", "") => self.open_add(),
            ("add", path) => {
                self.open_add();
                self.add.insert(path);
                self.add_buddy();
            }
            ("open", target) if !target.is_empty() => {
                if let Some(place) = self.find_place(target) {
                    self.choose_place(place);
                } else {
                    self.say("no conversation by that name; use :open NAME or :open #GROUP");
                }
            }
            ("cc", "") => self.mark(),
            ("cc", target) => {
                if let Some(target) = self
                    .find_place(target)
                    .and_then(|place| self.target_at(place))
                {
                    self.toggle_mark(target);
                } else {
                    self.say("no conversation by that name; use :cc NAME or :cc #GROUP");
                }
            }
            ("clearcc", "") => {
                self.marked.clear();
                self.notice = None;
            }
            ("send", "") => return self.send(),
            ("forward", "") => self.start_passing(),
            ("keep", "") => self.keep_group(),
            ("forget", "") => self.forget(),
            _ => self.say("unknown command or invalid arguments; see :help"),
        }
        Vec::new()
    }

    fn find_place(&self, name: &str) -> Option<usize> {
        if let Some(group) = name.strip_prefix('#') {
            return self
                .groups
                .iter()
                .position(|item| item.name == group.trim());
        }
        self.conversations
            .iter()
            .position(|talk| talk.name.as_deref() == Some(name))
            .map(|at| self.groups.len() + at)
    }

    fn complete_command(&mut self) {
        let Some(command) = &self.command else { return };
        if command.at != command.text.len() {
            return;
        }
        let (choices, at) = self
            .completion
            .take()
            .unwrap_or_else(|| (self.command_choices(&command.text), 0));
        if let Some(next) = choices.get(at) {
            self.command = Some(Input {
                text: next.clone(),
                at: next.len(),
            });
            let next_at = if choices.len() == 1 {
                return;
            } else {
                (at + 1) % choices.len()
            };
            self.completion = Some((choices, next_at));
        }
    }

    fn command_choices(&self, text: &str) -> Vec<String> {
        let Some((verb, prefix)) = text.split_once(char::is_whitespace) else {
            return [
                "add", "cc", "clearcc", "forget", "forward", "help", "keep", "open", "quit",
                "reload", "send", "settings",
            ]
            .into_iter()
            .filter(|verb| verb.starts_with(text))
            .map(|verb| format!("{verb} "))
            .collect();
        };
        let prefix = prefix.trim_start();
        let mut choices = match verb {
            "open" | "cc" => self
                .conversations
                .iter()
                .filter_map(|talk| talk.name.clone())
                .chain(self.groups.iter().map(|group| format!("#{}", group.name)))
                .filter(|name| name.starts_with(prefix))
                .collect(),
            "add" => self.public_file_choices(prefix),
            _ => Vec::new(),
        };
        choices.sort_unstable();
        choices.dedup();
        choices
            .into_iter()
            .map(|choice| format!("{verb} {choice}"))
            .collect()
    }

    fn public_file_choices(&self, prefix: &str) -> Vec<String> {
        let split = prefix.rfind(std::path::is_separator).map_or(0, |at| at + 1);
        let Some((written_dir, partial)) = prefix.split_at_checked(split) else {
            return Vec::new();
        };
        let cwd_path = if written_dir.is_empty() {
            "."
        } else {
            written_dir
        };
        let mut choices = Vec::new();
        for dir in [
            Path::new(cwd_path).to_path_buf(),
            self.settings.path(cwd_path),
        ] {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if !name.starts_with(partial) || name.chars().any(char::is_control) {
                    continue;
                }
                let path = entry.path();
                if path.is_dir() {
                    choices.push(format!("{written_dir}{name}{}", std::path::MAIN_SEPARATOR));
                } else if name.ends_with(".pub") && path.is_file() {
                    choices.push(format!("{written_dir}{name}"));
                }
            }
        }
        choices
    }

    fn reload_address_book(&mut self) {
        let settings = match Settings::load_existing(&self.settings_file) {
            Ok(settings) => settings,
            Err(why) => {
                self.say(format!("config not reloaded: {why}"));
                return;
            }
        };
        if !self.settings.same_session(&settings) {
            self.say("connection settings changed; restart kard to use this config");
            return;
        }
        let buddies: Vec<_> = settings
            .buddies
            .iter()
            .map(|buddy| (identity_id(&buddy.public), buddy))
            .collect();
        let history_only = self
            .conversations
            .iter()
            .filter(|talk| {
                !talk.messages.is_empty() && !buddies.iter().any(|(id, _)| *id == talk.id)
            })
            .count();
        if buddies.len() + history_only > MAX_CONVERSATIONS {
            self.say(format!(
                "config not reloaded: at most {MAX_CONVERSATIONS} conversations fit"
            ));
            return;
        }
        let selected = self.target_of_choice();
        let scroll = self.scrolled;
        self.conversations.retain_mut(|talk| {
            talk.name = buddies
                .iter()
                .find(|(id, _)| *id == talk.id)
                .map(|(_, buddy)| buddy.name.clone());
            talk.confirmed() || !talk.messages.is_empty()
        });
        for (id, buddy) in buddies {
            if self.conversation(&id).is_none() {
                self.talk_to(buddy.name.clone(), buddy.public.clone());
            }
        }
        self.settings = settings;
        self.chosen = None;
        self.group_chosen = None;
        self.marked.clear();
        self.scrolled = 0;
        self.follow_groups();
        if let Some(place) = (0..self.places())
            .find(|&place| selected.is_some() && self.target_at(place) == selected)
        {
            self.choose_place(place);
            self.scrolled = scroll;
        } else if self.places() != 0 && self.input.text.is_empty() {
            self.choose_place(0);
        }
        self.say("contacts and groups reloaded");
    }

    fn open_add(&mut self) {
        self.add.clear();
        self.screen = Screen::Add;
    }

    fn move_choice(&mut self, down: bool) {
        let count = self.places();
        if count == 0 {
            return;
        }
        let at = match self.chosen_place() {
            Some(at) => match down {
                true => (at + 1).min(count - 1),
                false => at.saturating_sub(1),
            },
            None => 0,
        };
        self.choose_place(at);
    }

    /// Forgets the chosen buddy, and everything that was said to them: out of
    /// the settings and of every group too. A group the settings have is not
    /// forgotten this way; one only its members told of is, for this session.
    fn forget(&mut self) {
        if let Some(at) = self.group_chosen {
            let Some(group) = self.groups.get(at) else {
                return;
            };
            if group.kept {
                self.say(format!(
                    "{} is a group: it is in the settings file, and d forgets a buddy",
                    group.name
                ));
                return;
            }
            let name = group.name.clone();
            self.groups.remove(at);
            self.group_chosen = None;
            self.tidy_marks();
            self.left.push(name.clone());
            self.scrolled = 0;
            if self.places() > 0 {
                self.choose_place(0);
            }
            self.say(format!(
                "forgot {name}: its members' messages told of it; it is not taken in again \
                 this session"
            ));
            return;
        }
        let Some(at) = self.chosen_index() else {
            return;
        };
        let Some(conversation) = self.conversations.get(at) else {
            return;
        };
        let (forgotten, id) = (conversation.label(), conversation.id);
        let buddy = self.settings.buddy(&id).is_some();
        if buddy {
            self.settings.forget_buddy(&id);
            self.follow_groups();
        }
        self.conversations.remove(at);
        self.tidy_marks();
        let count = self.conversations.len();
        self.chosen = match count {
            0 => None,
            count => Some(at.min(count - 1)),
        };
        self.scrolled = 0;
        if let Some(conversation) = self.chosen.and_then(|at| self.conversations.get_mut(at)) {
            conversation.unread = 0;
        }
        let mut said = format!("forgot {forgotten}");
        if buddy && let Err(error) = self.settings.save(self.settings_file.as_path()) {
            said.push_str(&format!(
                "; the settings file could not be written, so they are still in it ({error})"
            ));
        }
        // Room again, for whoever was left out.
        if self.ignored != 0 {
            said.push_str(&format!(
                "; {} messages from unknown senders were ignored",
                self.ignored
            ));
            self.ignored = 0;
        }
        self.say(said);
    }

    /// Sends what was typed to the chosen one, and to whoever else is marked.
    fn send(&mut self) -> Vec<Outgoing> {
        let text = self.input.text.trim().to_owned();
        if text.is_empty() {
            return Vec::new();
        }
        if text.len() > MAX_CONTENT_LEN {
            self.say(format!(
                "not sent: the message is {} bytes, and the limit is {MAX_CONTENT_LEN}",
                text.len()
            ));
            return Vec::new();
        }
        self.deliver(text, None)
    }

    /// Where a send goes: the chosen row and whoever else is marked, each once.
    fn destinations(&self) -> Vec<Target> {
        let mut to: Vec<Target> = self.target_of_choice().into_iter().collect();
        for marked in &self.marked {
            if !to.contains(marked) {
                to.push(marked.clone());
            }
        }
        to
    }

    /// Who else a send goes to but `one`: the copy each one gets says so.
    fn others(&self, one: &Target) -> Vec<Other> {
        self.destinations()
            .iter()
            .filter(|target| *target != one)
            .map(|target| match target {
                Target::Group(name) => Other::Group(name.clone()),
                Target::Talk(id) => Other::Code(id_prefix(id)),
            })
            .collect()
    }

    /// Sends `text` to every destination, each their own sealed copy. Where it
    /// goes to more than one, each copy says who else got it; where it holds
    /// the words of someone else, `forwarded` says whose.
    fn deliver(&mut self, text: String, forwarded: Option<Forwarded>) -> Vec<Outgoing> {
        let destinations = self.destinations();
        if destinations.is_empty() {
            self.say("there is no one to send to; use :add to add a buddy");
            return Vec::new();
        }
        let shown = printable(text.as_bytes());
        let time = local_message_time();
        let mut outgoing = Vec::new();
        for target in destinations {
            let note = Note {
                group: None,
                cc: self.others(&target),
                forwarded: forwarded.clone(),
            };
            match &target {
                Target::Group(name) => {
                    self.copy_to_group(name, &text, &shown, &time, note, &mut outgoing)
                }
                Target::Talk(id) => {
                    self.copy_to_talk(id, &text, &shown, &time, note, &mut outgoing)
                }
            }
        }
        // Where nothing could go, what was typed stays to be sent elsewhere.
        if !outgoing.is_empty() {
            self.marked.clear();
            self.input.clear();
            self.scrolled = 0;
        }
        outgoing
    }

    /// One copy, to the conversation with `id`.
    fn copy_to_talk(
        &mut self,
        id: &IdentityId,
        text: &str,
        shown: &str,
        time: &str,
        note: Note,
        outgoing: &mut Vec<Outgoing>,
    ) {
        let Some(at) = self.conversation(id) else {
            return;
        };
        let tag = self.next_tag;
        self.next_tag += 1;
        let content = note.written(text);
        let Some(conversation) = self.conversations.get_mut(at) else {
            return;
        };
        keep(
            conversation,
            Message {
                mine: true,
                text: shown.to_owned(),
                state: State::Sending { tag },
                at: self.next_at,
                time: time.to_owned(),
                note,
            },
        );
        self.next_at += 1;
        outgoing.push(Outgoing {
            public: conversation.public.clone(),
            text: content,
            tag,
        });
    }

    /// One copy for each member of the group `name`, each saying which group
    /// it is for and who, as this client has it, is in it. The group shows one
    /// line, with what became of it for each.
    fn copy_to_group(
        &mut self,
        name: &str,
        text: &str,
        shown: &str,
        time: &str,
        mut note: Note,
        outgoing: &mut Vec<Outgoing>,
    ) {
        let Some(group) = self.groups.iter().find(|group| group.name == name) else {
            return;
        };
        let members: Vec<(PublicIdentity, IdentityId)> = group
            .members
            .iter()
            .filter_map(|id| {
                self.conversations
                    .iter()
                    .find(|talk| &talk.id == id)
                    .map(|talk| (talk.public.clone(), *id))
            })
            .collect();
        let mut codes = vec![self.code()];
        codes.extend(group.members.iter().map(id_prefix));
        if members.is_empty() {
            self.say(format!("no one is left in {name}"));
            return;
        }
        note.group = Some(GroupSaid {
            name: name.to_owned(),
            members: codes,
        });
        let content = note.written(text);
        let cc = self.names(&note.cc);
        let from = note.forwarded.clone();
        let at = self.next_at;
        self.next_at += 1;
        let mut to = Vec::with_capacity(members.len());
        for (public, id) in members {
            let tag = self.next_tag;
            self.next_tag += 1;
            to.push((id, State::Sending { tag }));
            outgoing.push(Outgoing {
                public,
                text: content.clone(),
                tag,
            });
        }
        if let Some(group) = self.groups.iter_mut().find(|group| group.name == name) {
            group.log.push(GroupLine::Sent {
                at,
                time: time.to_owned(),
                text: shown.to_owned(),
                to,
                cc,
                from,
            });
            while group.log.len() > MAX_MESSAGES {
                group.log.remove(0);
            }
        }
    }

    // ---------------------------------------------------------- passing on

    /// Starts passing on a message from where the choice is: the newest is
    /// looked at first.
    fn start_passing(&mut self) {
        if self.here() == 0 {
            self.say("there is nothing here to pass on");
            return;
        }
        self.marked.clear();
        self.passing = Some(Passing {
            back: 0,
            quote: None,
        });
        self.scrolled = 0;
    }

    fn look(&mut self, down: bool) {
        let newest = self.here().saturating_sub(1);
        let Some(passing) = self.passing.as_mut() else {
            return;
        };
        passing.back = match down {
            true => passing.back.saturating_sub(1),
            false => (passing.back + 1).min(newest),
        };
    }

    /// The message looked at is the one to pass on.
    fn pick(&mut self) {
        let Some(passing) = self.passing.as_ref() else {
            return;
        };
        let Some(quote) = self.quote(passing.back) else {
            return;
        };
        if let Some(passing) = self.passing.as_mut() {
            passing.quote = Some(quote);
        }
    }

    fn cancel_passing(&mut self) {
        self.passing = None;
        self.marked.clear();
        self.say("not passed on");
    }

    /// The message `back` from the newest where the choice is, as it is passed
    /// on: whose words it holds as it said itself, or as whoever signed it.
    fn quote(&self, back: usize) -> Option<Quote> {
        if let Some(at) = self.group_chosen {
            let group = self.groups.get(at)?;
            let line = group.log.get(group.log.len().checked_sub(1 + back)?)?;
            return Some(match line {
                GroupLine::Said {
                    from, text, note, ..
                } => Quote {
                    from: Some(note.forwarded.clone().unwrap_or_else(|| Forwarded {
                        code: id_prefix(from),
                        name: self.nick(from),
                        in_group: Some(group.name.clone()),
                    })),
                    text: text.clone(),
                },
                GroupLine::Sent { text, from, .. } => Quote {
                    from: from.clone(),
                    text: text.clone(),
                },
            });
        }
        let talk = self.conversations.get(self.chosen_index()?)?;
        let message = talk
            .messages
            .get(talk.messages.len().checked_sub(1 + back)?)?;
        // What this client sent holds someone else's words only where it said so.
        let from = if message.mine {
            message.note.forwarded.clone()
        } else {
            Some(message.note.forwarded.clone().unwrap_or_else(|| Forwarded {
                code: id_prefix(&talk.id),
                name: talk.name.clone(),
                in_group: None,
            }))
        };
        Some(Quote {
            from,
            text: message.text.clone(),
        })
    }

    /// Sends the message picked to the chosen row and whoever else is marked.
    fn pass_on(&mut self) -> Vec<Outgoing> {
        let Some(passing) = self.passing.take() else {
            return Vec::new();
        };
        let Some(quote) = passing.quote else {
            return Vec::new();
        };
        let to: Vec<String> = self
            .destinations()
            .iter()
            .map(|target| match target {
                Target::Group(name) => format!("# {name}"),
                Target::Talk(id) => self.named(id),
            })
            .collect();
        let outgoing = self.deliver(quote.text.clone(), quote.from.clone());
        if outgoing.is_empty() {
            // Nowhere it could go: it is still to be passed on.
            self.passing = Some(Passing {
                quote: Some(quote),
                back: passing.back,
            });
        } else {
            self.say(format!("passed on to {}", to.join(", ")));
        }
        outgoing
    }

    /// Marks the chosen row to send to with the others marked, or unmarks it.
    fn mark(&mut self) {
        let Some(target) = self.target_of_choice() else {
            return;
        };
        self.toggle_mark(target);
    }

    fn toggle_mark(&mut self, target: Target) {
        self.notice = None;
        if self.marked.contains(&target) {
            self.marked.retain(|marked| *marked != target);
        } else {
            self.marked.push(target);
        }
    }

    /// Keeps the chosen group in the settings file, and takes in who its
    /// members said is in it. What cannot be written is kept for this session.
    fn keep_group(&mut self) {
        let Some(at) = self.group_chosen else {
            self.say("F4 keeps a group in the settings file: choose a group first");
            return;
        };
        let Some(group) = self.groups.get(at) else {
            return;
        };
        let (kept, name) = (group.kept, group.name.clone());
        let told = group.told.clone();
        let members: Vec<String> = group
            .members
            .iter()
            .chain(&group.told)
            .filter_map(|id| self.nick(id))
            .collect();
        if kept && told.is_empty() {
            self.say(format!("{name} is in the settings file already"));
            return;
        }
        let mut settings = self.settings.clone();
        let mut said = if kept {
            let Some(file) = settings.groups.iter_mut().find(|file| file.name == name) else {
                return;
            };
            let mut taken = Vec::new();
            for id in &told {
                if let Some(nick) = self.nick(id)
                    && !file.members.contains(&nick)
                    && file.members.len() < MAX_GROUP_MEMBERS
                {
                    file.members.push(nick.clone());
                    taken.push(nick);
                }
            }
            if taken.is_empty() {
                self.say(format!(
                    "{name} is full: a group has {MAX_GROUP_MEMBERS} members at most"
                ));
                return;
            }
            format!("{name} took in {}, as its members said", taken.join(", "))
        } else {
            // What the file would refuse is not written: a buddy's name, or
            // more groups than it has room for.
            if self.settings.buddies.iter().any(|buddy| buddy.name == name) {
                self.say(format!(
                    "{name} is what a buddy is called: a group in the settings file \
                     cannot be"
                ));
                return;
            }
            if settings.groups.len() >= MAX_GROUPS {
                self.say(format!(
                    "{MAX_GROUPS} groups are kept at most; the settings file has them all"
                ));
                return;
            }
            settings.groups.push(GroupFile {
                name: name.clone(),
                members,
            });
            format!("kept {name} in the settings file")
        };
        let written = settings.save(self.settings_file.as_path());
        match &written {
            Ok(()) => self.settings = settings,
            Err(error) => {
                said.push_str(&format!(
                    "; the settings file could not be written, so it is for now ({error})"
                ));
            }
        }
        if let Some(group) = self.groups.iter_mut().find(|group| group.name == name) {
            // For this session either way: as the file has it where it was
            // written, and as told of, to be kept again or forgotten, where not.
            group.kept = written.is_ok();
            for id in std::mem::take(&mut group.told) {
                if !group.members.contains(&id) {
                    group.members.push(id);
                }
            }
        }
        self.say(said);
    }

    fn on_settings_key(&mut self, key: KeyEvent) {
        let save = key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL);
        if self.editing {
            match key.code {
                KeyCode::Char(unit) if typed(key.modifiers) => {
                    let unit = unit.to_string();
                    self.edit(&unit);
                }
                KeyCode::Backspace => self.edit_backspace(),
                KeyCode::Delete => self.edit_delete(),
                KeyCode::Left => self.edit_left(),
                KeyCode::Right => self.edit_right(),
                KeyCode::Home => self.form_cursor = 0,
                KeyCode::End => self.form_cursor = self.form_text().len(),
                _ => {}
            }
            if save || matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
                self.editing = false;
                if save {
                    self.save();
                }
            }
            return;
        }
        if save {
            self.save();
            return;
        }
        match key.code {
            KeyCode::Up => self.field = Field::at(self.field.index().saturating_sub(1)),
            KeyCode::Down => {
                self.field = Field::at((self.field.index() + 1).min(Field::ALL.len() - 1))
            }
            // Back to the conversations; what was typed is dropped with the screen.
            KeyCode::Esc => self.screen = Screen::Chat,
            KeyCode::Enter => {
                self.problem = None;
                if self.field == Field::Key && self.form.private_key.is_some() {
                    self.problem =
                        Some("the private key is embedded in the configuration file".to_owned());
                } else if self.field == Field::Proxy {
                    self.form.proxy = self.form.proxy.next();
                } else {
                    self.editing = true;
                    self.form_cursor = self.form_text().len();
                }
            }
            _ => {}
        }
    }

    fn form_text(&self) -> String {
        self.form.text(self.field).to_owned()
    }

    /// Puts `typed` into the field being edited, at its cursor.
    fn edit(&mut self, typed: &str) {
        if let Some(text) = self.form.text_mut(self.field) {
            let mut input = Input {
                text: std::mem::take(text),
                at: self.form_cursor,
            };
            input.insert(typed);
            self.form_cursor = input.at;
            *text = input.text;
        }
    }

    fn edit_backspace(&mut self) {
        if let Some(text) = self.form.text_mut(self.field) {
            let mut input = Input {
                text: std::mem::take(text),
                at: self.form_cursor,
            };
            input.backspace();
            self.form_cursor = input.at;
            *text = input.text;
        }
    }

    fn edit_delete(&mut self) {
        if let Some(text) = self.form.text_mut(self.field) {
            let mut input = Input {
                text: std::mem::take(text),
                at: self.form_cursor,
            };
            input.delete();
            self.form_cursor = input.at;
            *text = input.text;
        }
    }

    fn edit_left(&mut self) {
        let mut input = Input {
            text: self.form_text(),
            at: self.form_cursor,
        };
        input.left();
        self.form_cursor = input.at;
    }

    fn edit_right(&mut self) {
        let mut input = Input {
            text: self.form_text(),
            at: self.form_cursor,
        };
        input.right();
        self.form_cursor = input.at;
    }

    /// What `field` shows on the settings screen. The password is stars,
    /// cursor or no cursor.
    pub fn shown_field(&self, field: Field) -> Shown {
        let stars = "*".repeat(self.form.proxy_password.chars().count());
        // Only the field being typed into has a cursor in it.
        if field != self.field || !self.editing {
            let whole = match field {
                Field::Proxy => self.form.proxy.name().to_owned(),
                Field::ProxyPassword => stars,
                Field::Key if self.form.private_key.is_some() => "embedded in config".to_owned(),
                other => self.form.text(other).to_owned(),
            };
            return Shown {
                before: whole,
                at: String::new(),
                after: String::new(),
            };
        }
        // The proxy's way is chosen with Enter, never typed into.
        if field == Field::Proxy {
            return Shown {
                before: self.form.proxy.name().to_owned(),
                at: String::new(),
                after: String::new(),
            };
        }
        if field == Field::ProxyPassword {
            return Shown {
                before: stars,
                at: " ".to_owned(),
                after: String::new(),
            };
        }
        let text = self.form.text(field);
        let (before, after) = text.split_at(self.form_cursor.min(text.len()));
        let mut after = after.chars();
        Shown {
            before: before.to_owned(),
            at: after.next().map(String::from).unwrap_or_default(),
            after: after.collect(),
        }
    }

    /// Saves what is on the settings screen, if a connection can be made from
    /// it, and goes back to the conversations to make one.
    fn save(&mut self) {
        self.editing = false;
        if let Err(why) = self.form.check() {
            self.problem = Some(why);
            return;
        }
        if let Err(why) = self.form.save(self.settings_file.as_path()) {
            self.problem = Some(why);
            return;
        }
        self.settings = self.form.clone();
        self.problem = None;
        self.screen = Screen::Chat;
        self.reconnect = true;
        self.say("settings saved; connecting");
    }

    fn on_add_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::Chat,
            KeyCode::Enter if key.modifiers == KeyModifiers::NONE => self.add_buddy(),
            _ => {
                self.add.on_key(key);
            }
        }
    }

    /// Makes a buddy of the public identity in the file whose path was typed,
    /// called after the file, and keeps them in the settings: a conversation
    /// with them is there from then on.
    fn add_buddy(&mut self) {
        let file = self.add.text.trim().to_owned();
        if file.is_empty() {
            self.screen = Screen::Chat;
            return;
        }
        let written = Path::new(&file);
        let resolved = if file.starts_with("~/") || matches!(written.try_exists(), Ok(false)) {
            self.settings.path(&file)
        } else {
            written.to_path_buf()
        };
        let public = match keyfile::read_public(&resolved) {
            Err(why) => {
                self.say(format!("not added, {why}"));
                return;
            }
            Ok(public) => public,
        };
        let id = identity_id(&public);
        let name = Path::new(&file)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or(&file);
        let name = printable(name.as_bytes());
        if self.conversation(&id).is_none() && self.conversations.len() >= MAX_CONVERSATIONS {
            self.say(format!(
                "{MAX_CONVERSATIONS} conversations are kept at most; forget one first"
            ));
            return;
        }
        let mut settings = self.settings.clone();
        if let Err(why) = settings.add_buddy(&name, public.clone()) {
            self.say(format!("not added, {why}"));
            return;
        }
        if let Err(why) = settings.save_if_current(&self.settings_file, &self.settings) {
            self.say(format!("not added: {why}"));
            return;
        }
        self.settings = settings;
        let Some(at) = self.talk_to(name, public) else {
            return;
        };
        self.choose(at);
        self.say(format!("added {file}"));
        self.screen = Screen::Chat;
    }

    /// One thing the session has to say.
    pub fn on_event(&mut self, event: Event) {
        match event {
            // The title says it is connected, in green: nothing more is said.
            Event::Connected => self.link = Connection::Up,
            Event::NotConnected { reason, again } => {
                self.link = self.down(format!("could not connect: {reason}"), again);
            }
            Event::Disconnected { reason, again } => {
                self.link = self.down(format!("disconnected ({reason})"), again);
            }
            Event::Sent { tag, outcome, .. } => {
                self.answered(tag, State::Sent(Status::of(outcome)))
            }
            Event::NotSent { tag, why, .. } => {
                self.answered(tag, State::Sent(Status::not_sent(why)));
            }
            Event::Received {
                from,
                sender,
                content,
            } => self.received(from, *sender, content),
            Event::Unopenable => {
                self.say("a packet arrived that does not open for this identity; not shown");
            }
            Event::OverTheLimit { per_second } => {
                self.say(format!(
                    "packets are arriving faster than {per_second} a second; the rest are dropped"
                ));
            }
            Event::Dropped { count } => {
                self.say(format!("dropped {count} packets over the limit"));
            }
            Event::Settled => {}
        }
    }

    /// The connection is down: when the session tries again is counted down in
    /// the title, and why it gave up is said once.
    fn down(&mut self, reason: String, again: Again) -> Connection {
        match again {
            Again::After(wait) => Connection::Down {
                reason,
                retry_at: Some(Instant::now() + wait),
            },
            Again::Never(why) => {
                self.say(format!("{reason}: {why}"));
                Connection::Down {
                    reason,
                    retry_at: None,
                }
            }
        }
    }

    /// The session answered for the message that was given `tag`.
    fn answered(&mut self, tag: u64, state: State) {
        let pending = State::Sending { tag };
        for message in self
            .conversations
            .iter_mut()
            .flat_map(|conversation| conversation.messages.iter_mut())
        {
            if message.state == pending {
                message.state = state;
                return;
            }
        }
        // What went to a group is kept by the group, one state for each copy.
        for there in self
            .groups
            .iter_mut()
            .flat_map(|group| group.log.iter_mut())
            .filter_map(|line| match line {
                GroupLine::Sent { to, .. } => Some(to),
                _ => None,
            })
            .flatten()
        {
            if there.1 == pending {
                there.1 = state;
                return;
            }
        }
    }

    /// One thing came. A buddy's message that says it is for a group goes to
    /// that group, and only there: the group is the settings', or one its
    /// members told of. Everything else is the sender's conversation.
    fn received(&mut self, from: IdentityId, sender: PublicIdentity, content: Vec<u8>) {
        // What a message says of itself is read from a buddy's only: whoever
        // is no buddy may say anything.
        let buddy = self
            .conversations
            .iter()
            .any(|talk| talk.id == from && talk.confirmed());
        let (note, text) = match buddy.then(|| Note::read(&content)).flatten() {
            Some(read) => read,
            None => (Note::default(), printable(&content)),
        };
        let at = self.next_at;
        self.next_at += 1;
        let time = local_message_time();
        // Said to be for a group this client is in, by one in it: shown there.
        let mine = self.code();
        let theirs = id_prefix(&from);
        let place = note
            .group
            .as_ref()
            .filter(|group| group.members.contains(&mine) && group.members.contains(&theirs))
            .and_then(|said| self.group_for(said));
        // Shown in the group, the claim to be for it is not kept: the group says
        // so itself. Shown in the sender's conversation, it is, to say why it
        // is there.
        let note = match place {
            Some(_) => Note {
                group: None,
                ..note
            },
            None => note,
        };
        if let Some(place) = place {
            let seen = self.group_chosen == Some(place);
            if let Some(chat) = self.groups.get_mut(place) {
                chat.log.push(GroupLine::Said {
                    at,
                    time,
                    from,
                    text,
                    note: Note {
                        group: None,
                        ..note
                    },
                });
                while chat.log.len() > MAX_MESSAGES {
                    chat.log.remove(0);
                }
                if !seen {
                    chat.unread += 1;
                }
            }
            if self.chosen_place().is_none() {
                self.choose_group(place);
            }
            return;
        }
        let message = Message {
            mine: false,
            text,
            state: State::Received,
            at,
            time,
            note,
        };
        if let Some(at) = self.conversation(&from) {
            let seen = self.chosen_index() == Some(at);
            if let Some(conversation) = self.conversations.get_mut(at) {
                keep(conversation, message);
                if !seen {
                    conversation.unread += 1;
                }
            }
            return;
        }
        if self.conversations.len() >= MAX_CONVERSATIONS {
            self.ignored += 1;
            if self.ignored == 1 {
                self.say(format!(
                    "{MAX_CONVERSATIONS} conversations are kept at most; messages from anyone \
                     else are ignored until one is forgotten (choose it and press d)"
                ));
            }
            return;
        }
        // Whoever signed it, until a public identity file says otherwise.
        self.conversations.push(Conversation {
            id: from,
            public: sender,
            name: None,
            messages: vec![message],
            unread: 1,
        });
        if self.chosen_place().is_none() {
            self.choose(self.conversations.len() - 1);
        }
    }

    /// The group a buddy's message says it is for: one the settings have, or
    /// one taken in for this session. Who is in it, as the message says, are
    /// buddies here or no one: a message cannot be sealed for anyone else.
    fn group_for(&mut self, said: &GroupSaid) -> Option<usize> {
        let mut named: Vec<IdentityId> = said
            .members
            .iter()
            .filter_map(|code| self.buddy_with_code(code))
            .collect();
        if let Some(at) = self.groups.iter().position(|group| group.name == said.name) {
            let group = self.groups.get_mut(at)?;
            for id in named {
                if !group.members.contains(&id) && !group.told.contains(&id) {
                    // What the file has is kept as it is until F4; what members
                    // told of grows as they say.
                    if group.kept {
                        group.told.push(id);
                    } else if group.members.len() < MAX_GROUP_MEMBERS {
                        group.members.push(id);
                    }
                }
            }
            return Some(at);
        }
        if self.left.contains(&said.name)
            || self.groups.len() >= MAX_GROUPS
            || crate::config::check_name(&said.name).is_err()
            || self
                .settings
                .buddies
                .iter()
                .any(|buddy| buddy.name == said.name)
        {
            return None;
        }
        named.retain(|id| self.nick(id).is_some());
        named.truncate(MAX_GROUP_MEMBERS);
        self.groups.push(GroupChat {
            name: said.name.clone(),
            members: named,
            kept: false,
            told: Vec::new(),
            unread: 0,
            log: Vec::new(),
        });
        Some(self.groups.len() - 1)
    }
}

fn local_message_time() -> String {
    chrono::Local::now().format("%H:%M").to_string()
}

/// What is shown after one line of this client's own in a group: what became
/// of it for each member, counted.
fn group_status(to: &[(IdentityId, State)]) -> String {
    let states: Vec<&State> = to.iter().map(|(_, state)| state).collect();
    let (mut away, mut limit, mut unknown, mut unsent, mut sending) = (0, 0, 0, 0, 0);
    let mut forwarded = 0;
    for state in &states {
        match state {
            State::Sending { .. } => sending += 1,
            State::Received => {}
            State::Sent(Status::Forwarded) => forwarded += 1,
            State::Sent(Status::Unreachable) => away += 1,
            State::Sent(Status::Congested) => limit += 1,
            State::Sent(Status::Unknown | Status::Failed(_)) => unknown += 1,
            State::Sent(Status::NotSent(_)) => unsent += 1,
        }
    }
    if forwarded == states.len() {
        return format!("✓\u{a0}{forwarded}/{}", states.len());
    }
    if sending == states.len() {
        return "…\u{a0}sending".to_owned();
    }
    let mark = if forwarded == 0 && sending == 0 && unknown == 0 {
        '✗'
    } else {
        '✓'
    };
    let mut said = vec![format!("{mark}\u{a0}{forwarded}/{}", states.len())];
    for (count, mark, what) in [
        (away, "✗", "with no one connected"),
        (limit, "✗", "over a relay limit"),
        (unknown, "?", "not known"),
        (unsent, "✗", "not sent"),
        (sending, "…", "still sending"),
    ] {
        if count > 0 {
            said.push(format!("{mark}\u{a0}{count} {what}"));
        }
    }
    said.join(" · ")
}

/// Keeps a message, and forgets the oldest when there are too many.
fn keep(conversation: &mut Conversation, message: Message) {
    conversation.messages.push(message);
    while conversation.messages.len() > MAX_MESSAGES {
        conversation.messages.remove(0);
    }
}

#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;
