//! What a user configures, and the one file it lives in.
//!
//! One identity, one file: `key = value` lines for what a connection needs,
//! then a section for each group and for each buddy:
//!
//! ```text
//! # kard-tui's settings for one identity ...
//! relay = wss://relay.example/v1/ws
//! key = alice.key
//! name =            (what the title calls this identity; empty for the key file's name)
//! token-file =
//! proxy = socks5
//! proxy-host = 127.0.0.1
//! proxy-port = 7890
//! proxy-user =
//! proxy-password =
//!
//! [group friends]
//! members = bob, carol
//!
//! [buddy bob]
//! public =
//!     kard-public-v1
//!     <bob's public identity in hexadecimal, as `kard export` wrote it>
//! ```
//!
//! A path that is not absolute is relative to the file's directory, and `~`
//! is the home directory. Use `private-key` with the hexadecimal bytes of the
//! key file to embed the identity. The file is created 0600 because it can
//! hold a private key and a proxy password in the clear.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kard_client::{Login, Proxy, ProxyKind, RelayDial, keyfile};
use kard_core::{
    IdentityId, PublicIdentity, RelayEndpoint, SECRET_IDENTITY_LEN, SecretIdentity, identity_id,
};
use zeroize::Zeroizing;

/// A file of settings is never anywhere near this large: a buddy's public
/// identity is 6.7 KB of text, and there are at most [`MAX_BUDDIES`] of them.
const FILE_MAX: u64 = 4 * 1024 * 1024;
/// What a buddy or a group may be called at the longest.
const NAME_MAX: usize = 32;

/// The most buddies one identity keeps, which is also the most conversations.
pub const MAX_BUDDIES: usize = 256;
/// The most groups.
pub const MAX_GROUPS: usize = 64;
/// The most members a group has. A message to a group is a packet to each of
/// them, and the relay takes ten packets at a burst from one connection, then
/// five a second: past that it forwards none, and enough refusals in a row end
/// the connection.
pub const MAX_GROUP_MEMBERS: usize = 10;

const HEADER: &str = "# kard-tui's settings for one identity: `key = value` lines, then a [group NAME]\n\
                      # section for each group and a [buddy NAME] one for each buddy. kard-tui writes it.\n\
                      # private-key and proxy-password are kept in the clear; keep this file 0600.\n";

/// How the relay is reached: straight, or through a proxy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyChoice {
    /// Straight to the relay.
    #[default]
    None,
    Socks5,
    Http,
}

impl ProxyChoice {
    /// Every one, in the order the settings screen offers them.
    pub const ALL: [Self; 3] = [Self::None, Self::Socks5, Self::Http];

    /// What the settings file and the settings screen call it.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Socks5 => "socks5",
            Self::Http => "http",
        }
    }

    fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|choice| choice.name() == word)
    }

    /// The next one round, as the settings screen cycles through them.
    pub fn next(self) -> Self {
        let at = Self::ALL
            .iter()
            .position(|choice| *choice == self)
            .unwrap_or(0);
        let following = (at + 1) % Self::ALL.len();
        Self::ALL.get(following).copied().unwrap_or(Self::None)
    }
}

/// Someone this identity talks to: what they are called here, and their public
/// identity, which came in a file and which this file now keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Buddy {
    pub name: String,
    pub public: PublicIdentity,
}

/// A group as the file has it: what it is called, and which buddies are in
/// it. A message to it is sealed once for each of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub members: Vec<String>,
}

/// Everything a connection needs, as a user gives it, and who is talked to.
#[derive(Clone, Default, Eq)]
pub struct Settings {
    /// The relay, such as `wss://relay.example/v1/ws`.
    pub relay: String,
    /// The file of this client's private key, which `kard keygen` wrote.
    pub key: String,
    /// Hexadecimal private key from `private-key`, shared with the settings form.
    pub private_key: Option<Arc<Zeroizing<String>>>,
    /// What the title calls this identity. Empty for the name of the key file.
    pub name: String,
    /// The file a private relay's access token is in. Empty for a relay that
    /// needs none.
    pub token_file: String,
    pub proxy: ProxyChoice,
    pub proxy_host: String,
    pub proxy_port: String,
    pub proxy_user: String,
    /// In the clear, here and in the file. Never in `Debug`.
    pub proxy_password: String,
    /// In the order the file has them.
    pub buddies: Vec<Buddy>,
    /// In the order the file has them.
    pub groups: Vec<Group>,
    /// The directory the file is in. A path in the file that is not absolute
    /// is relative to it; empty when the settings came from nowhere.
    pub base: PathBuf,
}

// Two are equal when they say the same thing; where each was read from is not
// part of that.
impl PartialEq for Settings {
    fn eq(&self, other: &Self) -> bool {
        self.same_session(other) && self.buddies == other.buddies && self.groups == other.groups
    }
}

impl Settings {
    pub fn same_session(&self, other: &Self) -> bool {
        self.relay == other.relay
            && self.key == other.key
            && self.private_key.as_ref().map(|key| key.as_str())
                == other.private_key.as_ref().map(|key| key.as_str())
            && self.name == other.name
            && self.token_file == other.token_file
            && self.proxy == other.proxy
            && self.proxy_host == other.proxy_host
            && self.proxy_port == other.proxy_port
            && self.proxy_user == other.proxy_user
            && self.proxy_password == other.proxy_password
    }
}

// The password is not written out, not even in a debugger's summary.
impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("relay", &self.relay)
            .field("key", &self.key)
            .field("name", &self.name)
            .field("token_file", &self.token_file)
            .field("proxy", &self.proxy)
            .field("proxy_host", &self.proxy_host)
            .field("proxy_port", &self.proxy_port)
            .field("proxy_user", &self.proxy_user)
            .field(
                "proxy_password",
                &if self.proxy_password.is_empty() {
                    ""
                } else {
                    "<not shown>"
                },
            )
            .field("buddies", &self.buddies)
            .field("groups", &self.groups)
            .finish_non_exhaustive()
    }
}

/// The settings screen's fields, in the order it shows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Relay,
    Key,
    TokenFile,
    /// Which way the relay is reached. Not text: Enter chooses another way.
    Proxy,
    ProxyHost,
    ProxyPort,
    ProxyUser,
    ProxyPassword,
}

impl Field {
    /// Every one, in order.
    pub const ALL: [Self; 8] = [
        Self::Relay,
        Self::Key,
        Self::TokenFile,
        Self::Proxy,
        Self::ProxyHost,
        Self::ProxyPort,
        Self::ProxyUser,
        Self::ProxyPassword,
    ];

    /// The field `at` places from the first.
    pub fn at(at: usize) -> Self {
        Self::ALL.get(at).copied().unwrap_or(Self::Relay)
    }

    /// Where it comes among them.
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|field| *field == self)
            .unwrap_or(0)
    }

    /// What the settings screen calls it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Key => "key file",
            Self::TokenFile => "token file",
            Self::Proxy => "proxy",
            Self::ProxyHost => "proxy host",
            Self::ProxyPort => "proxy port",
            Self::ProxyUser => "proxy username",
            Self::ProxyPassword => "proxy password",
        }
    }

    /// What the settings file calls it.
    pub fn key(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Key => "key",
            Self::TokenFile => "token-file",
            Self::Proxy => "proxy",
            Self::ProxyHost => "proxy-host",
            Self::ProxyPort => "proxy-port",
            Self::ProxyUser => "proxy-user",
            Self::ProxyPassword => "proxy-password",
        }
    }

    /// The field the settings file calls `key`.
    fn read(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|field| field.key() == key)
    }

    /// What the settings file writes for this field of `settings`.
    fn written(self, settings: &Settings) -> String {
        match self {
            Self::Proxy => settings.proxy.name().to_owned(),
            other => settings.text(other).to_owned(),
        }
    }
}

impl Settings {
    /// The text of `field`, for the settings screen to show. The proxy's way
    /// is not text, and is empty here.
    pub fn text(&self, field: Field) -> &str {
        match field {
            Field::Relay => &self.relay,
            Field::Key => &self.key,
            Field::TokenFile => &self.token_file,
            Field::Proxy => "",
            Field::ProxyHost => &self.proxy_host,
            Field::ProxyPort => &self.proxy_port,
            Field::ProxyUser => &self.proxy_user,
            Field::ProxyPassword => &self.proxy_password,
        }
    }

    /// The text of `field`, for the settings screen to change.
    pub fn text_mut(&mut self, field: Field) -> Option<&mut String> {
        match field {
            Field::Relay => Some(&mut self.relay),
            Field::Key => Some(&mut self.key),
            Field::TokenFile => Some(&mut self.token_file),
            Field::Proxy => None,
            Field::ProxyHost => Some(&mut self.proxy_host),
            Field::ProxyPort => Some(&mut self.proxy_port),
            Field::ProxyUser => Some(&mut self.proxy_user),
            Field::ProxyPassword => Some(&mut self.proxy_password),
        }
    }

    /// What the title calls this identity: what the file says under `name`,
    /// or else what the key file is called, as a buddy is called after the
    /// file their public identity came in.
    pub fn name(&self) -> Option<String> {
        let said = self.name.trim();
        if !said.is_empty() {
            return Some(said.to_owned());
        }
        let stem = Path::new(self.key.trim()).file_stem()?.to_str()?;
        (!stem.is_empty()).then(|| stem.to_owned())
    }

    /// The proxy as the transport takes it: `None` when there is not one.
    pub fn proxy(&self) -> Result<Option<Proxy>, String> {
        let kind = match self.proxy {
            ProxyChoice::None => return Ok(None),
            ProxyChoice::Socks5 => ProxyKind::Socks5,
            ProxyChoice::Http => ProxyKind::Http,
        };
        let port = self.proxy_port.trim();
        let port = port
            .parse::<u16>()
            .map_err(|_| format!("the proxy port is not a number from 1 to 65535: {port}"))?;
        let user = self.proxy_user.trim();
        let password = self.proxy_password.trim();
        let login = match (user.is_empty(), password.is_empty()) {
            (true, true) => None,
            (true, false) => {
                return Err("the proxy password is set, but its username is not".to_owned());
            }
            (false, true) => {
                return Err("the proxy username is set, but its password is not".to_owned());
            }
            (false, false) => Some(Login::new(user, password)?),
        };
        Proxy::new(kind, self.proxy_host.trim(), port, login).map(Some)
    }

    /// A path as the file writes it, where it can be opened: `~` is the home
    /// directory, and what is not absolute is relative to the file's
    /// directory.
    pub fn path(&self, written: &str) -> PathBuf {
        let home = user_home();
        place(written.trim(), self.base.as_path(), home.as_deref())
    }

    /// The buddy whose identity is `id`, when there is one.
    pub fn buddy(&self, id: &IdentityId) -> Option<&Buddy> {
        self.buddies
            .iter()
            .find(|buddy| identity_id(&buddy.public) == *id)
    }

    /// Keeps `public` as a buddy called `name`. The file keeps it from here
    /// on: [`Settings::save`] writes it.
    pub fn add_buddy(&mut self, name: &str, public: PublicIdentity) -> Result<(), String> {
        check_name(name)?;
        if let Some(other) = self.buddies.iter().find(|buddy| buddy.public == public) {
            return Err(format!(
                "this identity is already a buddy, as {}",
                other.name
            ));
        }
        if let Some(other) = self.buddies.iter().find(|buddy| buddy.name == name) {
            return Err(format!(
                "there is a buddy called {} already, and it is another identity; give the file \
                 another name",
                other.name
            ));
        }
        if self.groups.iter().any(|group| group.name == name) {
            return Err(format!("there is a group called {name} already"));
        }
        if self.buddies.len() >= MAX_BUDDIES {
            return Err(format!(
                "{MAX_BUDDIES} buddies are kept at most; forget one first"
            ));
        }
        self.buddies.push(Buddy {
            name: name.to_owned(),
            public,
        });
        Ok(())
    }

    /// Forgets the buddy whose identity is `id`, and takes them out of every
    /// group: a group left with nobody in it goes too. What they were called.
    pub fn forget_buddy(&mut self, id: &IdentityId) -> Option<String> {
        let at = self
            .buddies
            .iter()
            .position(|buddy| identity_id(&buddy.public) == *id)?;
        let name = self.buddies.remove(at).name;
        self.groups.retain_mut(|group| {
            group.members.retain(|member| member != &name);
            !group.members.is_empty()
        });
        Some(name)
    }

    /// Whether a connection can be made from this, said before anything is
    /// written anywhere.
    pub fn check(&self) -> Result<(), String> {
        self.checked_identity().map(|_| ())
    }

    fn checked_identity(&self) -> Result<Arc<SecretIdentity>, String> {
        let relay = self.relay.trim();
        if relay.is_empty() {
            return Err(
                "the relay's address is not set, such as wss://relay.example/v1/ws".to_owned(),
            );
        }
        RelayEndpoint::parse(relay).map_err(|_| format!("{relay} is not a kard relay address"))?;
        let identity = match (&self.private_key, self.key.trim()) {
            (Some(key), "") => decode_private_key(key)?,
            (None, "") => {
                return Err(
                    "the file of your private key is not set; `kard keygen` wrote it".to_owned(),
                );
            }
            (None, path) => keyfile::read_key(&self.path(path))?,
            (Some(_), _) => return Err("use either key or private-key".to_owned()),
        };
        if !self.token_file.trim().is_empty() {
            keyfile::read_token(&self.path(&self.token_file))?;
        }
        self.proxy()?;
        Ok(Arc::new(identity))
    }

    /// The way to the relay, and the identity it proves.
    pub fn dial(&self) -> Result<(RelayDial, Arc<SecretIdentity>), String> {
        let identity = self.checked_identity()?;
        let token = (!self.token_file.trim().is_empty()).then(|| self.path(&self.token_file));
        let proxy = self.proxy()?;
        let dial = RelayDial::configured(
            identity.clone(),
            self.relay.trim(),
            token.as_deref(),
            proxy.as_ref(),
        )?;
        Ok((dial, identity))
    }

    /// The file as it is written.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::from(HEADER));
        for field in Field::ALL {
            text.push_str(field.key());
            text.push_str(" = ");
            text.push_str(&field.written(self));
            text.push('\n');
            if field == Field::Key {
                if let Some(key) = &self.private_key {
                    text.push_str("private-key = ");
                    text.push_str(key);
                    text.push('\n');
                }
                text.push_str("name = ");
                text.push_str(&self.name);
                text.push('\n');
            }
        }
        for group in &self.groups {
            text.push_str("\n[group ");
            text.push_str(&group.name);
            text.push_str("]\nmembers = ");
            text.push_str(&group.members.join(", "));
            text.push('\n');
        }
        for buddy in &self.buddies {
            text.push_str("\n[buddy ");
            text.push_str(&buddy.name);
            text.push_str("]\npublic =\n");
            for line in keyfile::public_text(&buddy.public).lines() {
                text.push_str("    ");
                text.push_str(line);
                text.push('\n');
            }
        }
        text
    }

    /// The file as it was written, or as a person wrote it. A line that starts
    /// with `#` is a comment; a setting that is not there is empty. After the
    /// settings come the groups and the buddies, each in a section of its own;
    /// a line that starts with a space carries on the one above it.
    pub fn from_text(text: &str) -> Result<Self, String> {
        let mut settings = Self::default();
        let mut part = Part::Top;
        // What the sections say, as written, until the whole file has been
        // read: who is in a group is checked against every buddy then. A
        // buddy's is the line `public` was on, and what came after it.
        let mut buddies: Vec<(String, Option<(usize, String)>)> = Vec::new();
        let mut groups: Vec<(String, Option<String>)> = Vec::new();
        // The line an indented line carries on.
        let mut open: Option<Open> = None;
        for (at, raw) in text.lines().enumerate() {
            let number = at + 1;
            if raw.starts_with([' ', '\t']) {
                // A comment, or nothing, carries nothing on, and closes nothing.
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let carried = match open {
                    Some(Open::Public { buddy }) => buddies
                        .get_mut(buddy)
                        .and_then(|(_, public)| public.as_mut())
                        .map(|(_, value)| value),
                    Some(Open::Members { group }) => groups
                        .get_mut(group)
                        .and_then(|(_, members)| members.as_mut()),
                    None => None,
                };
                if let Some(value) = carried {
                    if !value.is_empty() {
                        value.push('\n');
                    }
                    value.push_str(line);
                    continue;
                }
            }
            let line = raw.trim();
            // A comment, or nothing: what is open stays open under it.
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            open = None;
            if let Some(inner) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                let (kind, name) = inner.split_once(char::is_whitespace).ok_or_else(|| {
                    format!("line {number}: a section is written [buddy NAME] or [group NAME]")
                })?;
                let name = name.trim();
                check_name(name).map_err(|what| format!("line {number}: {what}"))?;
                match kind {
                    "buddy" => {
                        if buddies.iter().any(|(other, _)| other == name) {
                            return Err(format!("line {number}: {name} is already a buddy"));
                        }
                        buddies.push((name.to_owned(), None));
                        part = Part::Buddy;
                    }
                    "group" => {
                        if groups.iter().any(|(other, _)| other == name) {
                            return Err(format!(
                                "line {number}: there is already a group called {name}"
                            ));
                        }
                        if buddies.iter().any(|(other, _)| other == name) {
                            return Err(format!("line {number}: {name} is already a buddy"));
                        }
                        groups.push((name.to_owned(), None));
                        part = Part::Group;
                    }
                    other => {
                        return Err(format!(
                            "line {number}: a section is [buddy NAME] or [group NAME], not [{} NAME]",
                            brief(other)
                        ));
                    }
                }
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!("line {number} is not `key = value`"));
            };
            let (key, value) = (key.trim(), value.trim());
            match part {
                Part::Top if key == "private-key" => {
                    if settings.private_key.is_some() {
                        return Err(format!("line {number}: this file says private-key twice"));
                    }
                    decode_private_key(value).map_err(|why| format!("line {number}: {why}"))?;
                    settings.private_key = Some(Arc::new(Zeroizing::new(value.to_owned())));
                }
                Part::Top if key == "name" => {
                    if !settings.name.is_empty() {
                        return Err(format!("line {number}: this file says name twice"));
                    }
                    if value.chars().any(char::is_control) {
                        return Err(format!(
                            "line {number}: the name has a control character in it"
                        ));
                    }
                    if value.chars().count() > NAME_MAX {
                        return Err(format!(
                            "line {number}: the name is longer than {NAME_MAX} characters"
                        ));
                    }
                    settings.name = value.to_owned();
                }
                Part::Top => {
                    let field = Field::read(key).ok_or_else(|| {
                        format!("line {number}: {key} is not a setting kard-tui has")
                    })?;
                    match field {
                        Field::Proxy => {
                            settings.proxy = ProxyChoice::read(value).ok_or_else(|| {
                                format!(
                                    "line {number}: the proxy is none, socks5 or http, not {value}"
                                )
                            })?;
                        }
                        other => {
                            if let Some(text) = settings.text_mut(other) {
                                *text = value.to_owned();
                            }
                        }
                    }
                }
                Part::Buddy => {
                    let last = buddies.len().saturating_sub(1);
                    let (_, public) = buddies
                        .last_mut()
                        .ok_or_else(|| format!("line {number}: not under a section"))?;
                    if key != "public" {
                        return Err(format!(
                            "line {number}: a buddy has `public`, and nothing called {key}"
                        ));
                    }
                    if public.is_some() {
                        return Err(format!("line {number}: this buddy says `public` twice"));
                    }
                    *public = Some((number, value.to_owned()));
                    open = Some(Open::Public { buddy: last });
                }
                Part::Group => {
                    let last = groups.len().saturating_sub(1);
                    let (_, members) = groups
                        .last_mut()
                        .ok_or_else(|| format!("line {number}: not under a section"))?;
                    if key != "members" {
                        return Err(format!(
                            "line {number}: a group has `members`, and nothing called {key}"
                        ));
                    }
                    if members.is_some() {
                        return Err(format!("line {number}: this group says `members` twice"));
                    }
                    *members = Some(value.to_owned());
                    open = Some(Open::Members { group: last });
                }
            }
        }
        if settings.private_key.is_some() && !settings.key.is_empty() {
            return Err("use either key or private-key".to_owned());
        }
        for (name, public) in buddies {
            let (line, text) = public.ok_or_else(|| {
                format!(
                    "[buddy {name}] says nothing under `public`: the text of a public identity file"
                )
            })?;
            let public =
                keyfile::read_public_text(&text).map_err(|what| format!("line {line}: {what}"))?;
            if let Some(other) = settings
                .buddies
                .iter()
                .find(|buddy: &&Buddy| buddy.public == public)
            {
                return Err(format!(
                    "[buddy {name}] has the public identity [buddy {}] has",
                    other.name
                ));
            }
            settings.buddies.push(Buddy { name, public });
        }
        for (name, members) in groups {
            let members =
                members.ok_or_else(|| format!("[group {name}] says nothing under `members`"))?;
            let mut names: Vec<String> = Vec::new();
            for member in members.split(',') {
                let member = member.trim();
                if member.is_empty() {
                    continue;
                }
                if names.iter().any(|kept: &String| kept == member) {
                    return Err(format!("[group {name}] has {member} in it twice"));
                }
                names.push(member.to_owned());
            }
            if names.is_empty() {
                return Err(format!("[group {name}] has no one in it"));
            }
            if names.len() > MAX_GROUP_MEMBERS {
                return Err(format!(
                    "[group {name}] has {} in it, and a group has at most {MAX_GROUP_MEMBERS}",
                    names.len()
                ));
            }
            for member in &names {
                if !settings.buddies.iter().any(|buddy| &buddy.name == member) {
                    return Err(format!(
                        "[group {name}] has {member} in it, and there is no buddy called that"
                    ));
                }
            }
            settings.groups.push(Group {
                name,
                members: names,
            });
        }
        if settings.buddies.len() > MAX_BUDDIES {
            return Err(format!(
                "{} buddies are in this file, and at most {MAX_BUDDIES} are kept",
                settings.buddies.len()
            ));
        }
        if settings.groups.len() > MAX_GROUPS {
            return Err(format!(
                "{} groups are in this file, and at most {MAX_GROUPS} are kept",
                settings.groups.len()
            ));
        }
        Ok(settings)
    }

    /// Where the settings are, unless told otherwise: under the directory for
    /// configuration files, in `kard`.
    pub fn default_file() -> Result<PathBuf, String> {
        if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty()) {
            return Ok(PathBuf::from(dir).join("kard").join("kard-tui.conf"));
        }
        #[cfg(windows)]
        if let Some(dir) = env_path("APPDATA") {
            return Ok(dir.join("kard").join("kard-tui.conf"));
        }
        let home = user_home().ok_or("no configuration directory or home directory was found")?;
        Ok(home.join(".config").join("kard").join("kard-tui.conf"))
    }

    /// Nothing set, as for a file that is not there: what is put right later
    /// is relative to the directory of the file at `path`.
    pub fn empty_at(path: &Path) -> Self {
        Self {
            base: around(path),
            ..Self::default()
        }
    }

    /// Reads the settings. No file is no problem: everything is empty, and the
    /// settings screen is where it gets filled in.
    pub fn load(path: &Path) -> Result<Self, String> {
        Self::read(path, true)
    }

    pub fn load_existing(path: &Path) -> Result<Self, String> {
        Self::read(path, false)
    }

    fn read(path: &Path, allow_missing: bool) -> Result<Self, String> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if allow_missing && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::empty_at(path));
            }
            Err(error) => {
                return Err(problem(path, "could not open", &error));
            }
        };
        let metadata = file
            .metadata()
            .map_err(|error| problem(path, "could not read the details of", &error))?;
        if !metadata.is_file() {
            return Err(format!("{}: not a regular file", path.display()));
        }
        if metadata.len() > FILE_MAX {
            return Err(format!("{}: too large for a settings file", path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = metadata.mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{}: mode {:03o} lets other users read this file, and it may hold a private \
                     key or a proxy's password; make it 0600 and try again",
                    path.display(),
                    mode
                ));
            }
        }
        let mut text = Zeroizing::new(String::new());
        file.take(FILE_MAX + 1)
            .read_to_string(&mut text)
            .map_err(|error| problem(path, "is not text", &error))?;
        let mut settings =
            Self::from_text(&text).map_err(|why| format!("{}: {why}", path.display()))?;
        settings.base = around(path);
        Ok(settings)
    }

    /// Writes the settings, as a file only its owner can read. What was there
    /// is replaced whole or not at all.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.write(path, None)
    }

    pub fn save_if_current(&self, path: &Path, previous: &Self) -> Result<(), String> {
        self.write(path, Some(previous))
    }

    fn write(&self, path: &Path, previous: Option<&Self>) -> Result<(), String> {
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(|error| problem(dir, "could not create", &error))?;
        }
        // Written beside it, then moved into place: a file cut short is never left behind.
        let mut aside = path.as_os_str().to_owned();
        aside.push(".new");
        let aside = PathBuf::from(aside);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&aside)
            .map_err(|error| problem(&aside, "could not create", &error))?;
        let written = (|| {
            if let Some(previous) = previous
                && path
                    .try_exists()
                    .map_err(|error| problem(path, "could not check", &error))?
                && Self::load_existing(path)? != *previous
            {
                return Err("config changed on disk; use :reload before adding a buddy".to_owned());
            }
            file.write_all(self.to_text().as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|error| problem(&aside, "could not write", &error))
        })();
        drop(file);
        if let Err(error) = written {
            let _ = fs::remove_file(&aside);
            return Err(error);
        }
        fs::rename(&aside, path).map_err(|error| {
            let _ = fs::remove_file(&aside);
            problem(path, "could not put the settings in", &error)
        })
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn user_home() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(home) = env_path("USERPROFILE") {
        return Some(home);
    }
    env_path("HOME")
}

fn decode_private_key(text: &str) -> Result<SecretIdentity, String> {
    const BAD_ENCODING: &str = "private-key must be the hexadecimal bytes of a kard key file";
    if text.len() != SECRET_IDENTITY_LEN * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BAD_ENCODING.to_owned());
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(SECRET_IDENTITY_LEN));
    for at in (0..text.len()).step_by(2) {
        let pair = text.get(at..at + 2).ok_or(BAD_ENCODING)?;
        decoded.push(u8::from_str_radix(pair, 16).map_err(|_| BAD_ENCODING)?);
    }
    SecretIdentity::from_bytes(&decoded).map_err(|_| "invalid kard private-key".to_owned())
}

/// Which section the lines being read are in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Top,
    Buddy,
    Group,
}

/// The line that a line starting with a space carries on.
#[derive(Clone, Copy)]
enum Open {
    Public { buddy: usize },
    Members { group: usize },
}

/// The directory a file at `path` is in, made absolute: a name on its own is
/// in the working directory.
fn around(path: &Path) -> PathBuf {
    let whole = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|here| here.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    whole
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new(""))
        .to_path_buf()
}

/// `written` as a path to open: `~` is `home`, and what is not absolute is
/// relative to `base` when there is one.
fn place(written: &str, base: &Path, home: Option<&Path>) -> PathBuf {
    // With no home directory there is, `~` is a name like any other.
    if let Some(home) = home {
        if written == "~" {
            return home.to_path_buf();
        }
        if let Some(rest) = written.strip_prefix("~/") {
            return home.join(rest);
        }
    }
    let path = Path::new(written);
    match path.is_absolute() || base.as_os_str().is_empty() {
        true => path.to_path_buf(),
        false => base.join(path),
    }
}

/// `name` as an error may say it: whole when it is short, its first characters
/// when it is not.
fn brief(name: &str) -> String {
    let mut shown: String = name.chars().take(48).collect();
    if shown.chars().count() < name.chars().count() {
        shown.push('…');
    }
    shown
}

/// Whether a buddy or a group may be called `name`.
pub fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("a buddy and a group are called something: [buddy NAME]".to_owned());
    }
    if name.chars().any(char::is_control) {
        return Err(format!(
            "the name {} has a control character in it",
            brief(name)
        ));
    }
    // `[buddy NAME]` ends at a bracket, and a comma separates the members of
    // a group.
    if name.contains([',', '[', ']']) {
        return Err(format!(
            "the name {} has a comma or a bracket in it",
            brief(name)
        ));
    }
    if name.chars().count() > NAME_MAX {
        return Err(format!(
            "the name {} is longer than {NAME_MAX} characters",
            brief(name)
        ));
    }
    Ok(())
}

fn problem(path: &Path, what: &str, error: &std::io::Error) -> String {
    format!("{}: {what} ({error})", path.display())
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
