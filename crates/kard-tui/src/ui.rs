//! What the terminal shows of an [`App`].
//!
//! Everything that came from elsewhere, a message's content or a file's name,
//! was made printable before it came here. This only puts it on the screen.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use kard_client::display::id_prefix;

use crate::app::{App, Connection, Conversation, Focus, Said, Screen, Target};
use crate::config::Field;

/// Below this the terminal is told it is too small, and nothing else is drawn.
const LEAST_WIDTH: u16 = 64;
const LEAST_HEIGHT: u16 = 14;

/// What a conversation with someone who is not a buddy is told, over its
/// messages.
const UNCONFIRMED: &str = "Not a buddy: whoever signed what is here. Compare fingerprints out of band \
                           before you say anything that matters.";

/// What a group is told over its messages, so that nobody is surprised by what
/// the wire cannot say.
const GROUPING: &str = "A group is a convention between kard-tui's: each message is sealed for every \
                        member and sent on its own, and says it is for this group. Nothing on the \
                        wire checks that.";

/// What is told over a group its members' messages told of, which the settings
/// file does not have.
const TOLD_OF: &str = "Told of by its members' messages, and not in the settings file yet: F4 keeps \
                       it there, and d forgets it for now.";

/// What adding a buddy says of the file it asks for.
const ADDING: &str = "The file of a public identity, which `kard export` wrote. It becomes a buddy, \
                     called after the file, and is kept in the settings file. Whoever gave it to \
                     you is who you will be talking to: compare fingerprints out of band.";

/// What the help says, one line each.
const KEYS: &[&str] = &[
    "i / Esc           compose / return to Normal · j/k move · g/G first/last",
    ":open NAME        choose a buddy; use :open #GROUP for groups",
    ":cc [NAME]        toggle a copy · :clearcc clears copies",
    ":add [FILE], :settings, :send, :forward, :keep, :forget, :help, :quit · Tab completes",
    "Ctrl+C            leave kard-tui",
    "F1                these keys",
    "F2                settings: the relay, your key, a token file, and a proxy",
    ":reload           reload buddies and groups from the configuration file",
    "Tab               between the list and the message",
    "Up, Down, j, k    choose a buddy or a group · PageUp, PageDown scroll the messages",
    "Enter             over one: start typing · while typing: send · Ctrl+U clears what is typed",
    "Space             mark another one to send to as well: one message, a copy for each",
    "f                 pass a message on: Enter over one, then choose whom it goes to",
    "F4                keep the chosen group in the settings file, and take in whom members name",
    "d                 forget the chosen buddy, and everything said to them",
    "",
    "Message times use your clock: sent here or received here.",
    "After what you send:  ✓ means the relay says it forwarded the message. 2/2 counts copies.",
    "                      … sending     handed over; the relay has not answered yet",
    "                      ✗ …           not forwarded or not sent: why is said after it",
    "A group is what each client has for it. cc says who else a message went to, and forwarded",
    "from … whose words it holds, as the sender says: nothing on the wire checks any of it.",
    "? by someone: no public identity file was given for them, only whoever signed what they",
    "sent. Compare fingerprints out of band before you say anything that matters.",
    "Messages are kept in memory only, and are gone when kard-tui leaves.",
];

/// What is kept from one drawing to the next: where the list is scrolled.
#[derive(Default)]
pub struct View {
    /// The first conversation shown in the list.
    list_top: usize,
}

impl View {
    pub fn new() -> Self {
        Self::default()
    }
}

fn dim() -> Style {
    Style::new().add_modifier(Modifier::DIM)
}

fn focused() -> Style {
    Style::new().fg(Color::Cyan)
}

fn warn() -> Style {
    Style::new().fg(Color::Yellow)
}

/// The `index` rectangle of what a layout gave; an empty one if there is none.
fn at(areas: &[Rect], index: usize) -> Rect {
    areas.get(index).copied().unwrap_or_default()
}

/// A rectangle in the middle of `area`: `width` by `height`, or as much as
/// fits with a row and a column to spare at each side.
fn middle(area: Rect, width: u16, height: u16) -> Rect {
    middle_within(area, width, height, 1)
}

/// As `middle`, keeping `spare` rows at each side at least.
fn middle_within(area: Rect, width: u16, height: u16, spare: u16) -> Rect {
    let width = width.min(area.width.saturating_sub(2));
    let height = height.min(area.height.saturating_sub(spare.saturating_mul(2)));
    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

/// A dialog in the middle of `area`, `width` wide with `spare` rows, and as
/// many more as `text` takes wrapped inside it: none of it is cut off.
fn dialog(area: Rect, width: u16, spare: u16, text: Option<&str>) -> Rect {
    let width = width.min(area.width.saturating_sub(2));
    let said = text.map_or(0, |text| lines(text, width.saturating_sub(2)));
    middle(area, width, spare.saturating_add(said))
}

/// `text` in `style` over `area`, wrapped to its width.
fn text_block(frame: &mut Frame, text: &str, style: Style, area: Rect) {
    frame.render_widget(
        Paragraph::new(wrap(&[Span::styled(text, style)], area.width)),
        area,
    );
}

/// How many rows `text` takes once wrapped to `width`.
fn lines(text: &str, width: u16) -> u16 {
    u16::try_from(wrap(&[Span::raw(text)], width).len()).unwrap_or(u16::MAX)
}

/// One grapheme of a line, and how it is shown.
#[derive(Clone, Copy)]
struct Unit<'a> {
    text: &'a str,
    style: Style,
    width: usize,
}

impl Unit<'_> {
    /// Whether this is where a row may end. A no-break space is not: it keeps
    /// what it joins on one row, as the mark after a message and its words.
    fn is_space(&self) -> bool {
        self.text.chars().all(|unit| unit == ' ')
    }
}

/// `spans` as rows of at most `width` columns, in order and with nothing left
/// out. A row ends at the last space in it, where there is one; where there is
/// none to break at, it ends where the width runs out. That is what text
/// without spaces needs, which Chinese has none of: ratatui's own wrapping
/// would put a whole such line on rows of its own, under a row holding only
/// the marker before it.
fn wrap(spans: &[Span<'_>], width: u16) -> Vec<Line<'static>> {
    let width = usize::from(width);
    let units: Vec<Unit<'_>> = spans
        .iter()
        .flat_map(|span| {
            span.content.graphemes(true).map(move |text| Unit {
                text,
                style: span.style,
                width: text.width(),
            })
        })
        .collect();
    let mut rows = Vec::new();
    let mut rest = units.as_slice();
    while !rest.is_empty() {
        let (row, left) = first_row(rest, width);
        // So that this comes to an end: see `first_row`.
        debug_assert!(!row.is_empty());
        let mut shown: Vec<Span<'static>> = Vec::new();
        for unit in row {
            match shown.last_mut() {
                // What is shown the same way is one piece.
                Some(last) if last.style == unit.style => {
                    last.content.to_mut().push_str(unit.text);
                }
                _ => shown.push(Span::styled(unit.text.to_owned(), unit.style)),
            }
        }
        rows.push(Line::from(shown));
        rest = left;
    }
    rows
}

/// The first row of `units` in `width` columns, and what is left after it.
///
/// The first grapheme is on the row whatever its width: a row is never empty
/// while anything is left, which is what ends the loop in [`wrap`].
fn first_row<'a, 'b>(units: &'a [Unit<'b>], width: usize) -> (&'a [Unit<'b>], &'a [Unit<'b>]) {
    let Some((first, following)) = units.split_first() else {
        return (&[], &[]);
    };
    let mut used = first.width;
    // How many units fit on the row, and where the last space in them is.
    let mut fitted: usize = 1;
    let mut after_space = first.is_space().then_some(fitted);
    for unit in following {
        if used + unit.width > width {
            break;
        }
        used += unit.width;
        fitted += 1;
        if unit.is_space() {
            after_space = Some(fitted);
        }
    }
    // All that fits is on the row, unless it ends inside a word that would fit
    // on a row of its own: that word starts one instead. One that would not, as
    // text without spaces, is cut where the row ends.
    let (mut end, mut start) = (fitted, fitted);
    if let (Some(last), Some(next)) = (units.get(fitted - 1), units.get(fitted)) {
        let ends_in_word = !last.is_space() && !next.is_space();
        let word_start = after_space.unwrap_or(0);
        let word: usize = units
            .get(word_start..)
            .unwrap_or_default()
            .iter()
            .take_while(|unit| !unit.is_space())
            .map(|unit| unit.width)
            .sum();
        if ends_in_word && word_start > 0 && word <= width {
            end = word_start;
            start = word_start;
        } else if next.is_space() {
            // The row ends at a space: that is the break, and it is on neither row.
            start = fitted + 1;
        }
    }
    (
        units.get(..end).unwrap_or_default(),
        units.get(start..).unwrap_or_default(),
    )
}

fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}

/// How the connection is shown, by how it stands: green when it is up, yellow
/// while it is being made, red when it is down, dim when there is nothing to
/// connect with.
fn link_style(link: &Connection) -> Style {
    match link {
        Connection::Up => Style::new().fg(Color::Green),
        Connection::Trying => warn(),
        Connection::Off => dim(),
        Connection::Down { .. } => Style::new().fg(Color::Red),
    }
}

/// What this client's own words are shown in: the colour of what is being
/// typed, and of the pane it goes to.
fn mine() -> Style {
    Style::new().fg(Color::Cyan)
}

/// What a group is shown in, apart from the buddies.
fn group_look() -> Style {
    Style::new().fg(Color::Magenta).add_modifier(Modifier::BOLD)
}

/// The colour of a member's name in a group, by their place in it: the same
/// name is the same colour there for as long as kard-tui runs.
fn tone(at: usize) -> Style {
    const TONES: [Color; 3] = [Color::Yellow, Color::Magenta, Color::Green];
    let colour = TONES
        .get(at % TONES.len())
        .copied()
        .unwrap_or(Color::Yellow);
    Style::new().fg(colour).add_modifier(Modifier::BOLD)
}

pub fn draw(frame: &mut Frame, view: &mut View, app: &App) {
    let area = frame.area();
    if area.width < LEAST_WIDTH || area.height < LEAST_HEIGHT {
        let said = format!(
            "kard-tui needs at least {LEAST_WIDTH} columns and {LEAST_HEIGHT} rows; this terminal \
             has {} and {}",
            area.width, area.height
        );
        text_block(frame, &said, Style::new(), area);
        return;
    }
    chat(frame, view, app, area);
    match app.screen {
        Screen::Settings => settings(frame, app, area),
        Screen::Add => add(frame, app, area),
        Screen::Chat => {}
    }
    if app.help {
        help(frame, app, area);
    }
}

fn chat(frame: &mut Frame, view: &mut View, app: &App, area: Rect) {
    let keys = keys_line(app, area.width);
    let block = Block::default()
        .borders(Borders::ALL)
        .title_top(title(app, usize::from(area.width.saturating_sub(2))))
        .title_bottom(keys);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(4),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(block.inner(area));
    frame.render_widget(block, area);

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(((area.width.saturating_sub(2) * 3 + 5) / 10).min(35)),
            Constraint::Min(0),
        ]);
    let body = panes.split(at(&rows, 0));
    conversations(frame, view, app, at(&body, 0));
    messages(frame, app, at(&body, 1));
    notice(frame, app, at(&rows, 1));
    let composer = panes.split(at(&rows, 2));
    let composer = at(&composer, 1);
    let typing = app.screen == Screen::Chat && app.focus == Focus::Message;
    let (text, scroll) = typed_line(&app.input, "> ", typing, composer.width);
    frame.render_widget(Paragraph::new(text).scroll((0, scroll)), composer);
    if let Some(command) = &app.command {
        let line = at(&rows, 3);
        let (text, scroll) = typed_line(command, ":", true, line.width);
        frame.render_widget(Paragraph::new(text).scroll((0, scroll)), line);
    }
}

/// Keep the identity on the left and the current connection on the right.
fn title(app: &App, room: usize) -> Line<'static> {
    let (word, more) = app.link.words();
    let proxy = if more.is_none() {
        app.proxy_text().and_then(|address| {
            address
                .split_once("://")
                .map(|(scheme, _)| scheme.to_ascii_uppercase())
        })
    } else {
        None
    };
    let identity = app.me_name.as_deref().unwrap_or(app.me.as_str());
    let mut left = vec![Span::styled(" kard ", bold())];
    let mut right = Vec::new();
    if let Some(proxy) = proxy {
        right.push(Span::styled(format!("{proxy} · "), dim()));
    }
    right.push(Span::styled(word, link_style(&app.link)));

    if !identity.is_empty() {
        let reserve = more.as_ref().map_or(0, |reason| reason.width().min(32) + 3);
        let name_room = room.saturating_sub(width_of(&left) + width_of(&right) + reserve + 5);
        if name_room > 0 {
            left.push(Span::styled("/ ", dim()));
            left.push(Span::styled(fitted(identity, name_room), focused().bold()));
            left.push(Span::raw(" "));
        }
    }
    if let Some(reason) = more {
        let remaining = room.saturating_sub(width_of(&left) + width_of(&right) + 5);
        if remaining > 0 {
            right.push(Span::styled(
                format!(" · {}", fitted(&reason, remaining)),
                dim(),
            ));
        }
    } else if let Some(relay) = app.relay_label() {
        let available = room.saturating_sub(width_of(&left) + width_of(&right) + 6);
        if available >= 8 {
            left.push(Span::styled(
                format!("· {} ", fitted(&relay, available)),
                dim(),
            ));
        }
    }
    let gap = room.saturating_sub(width_of(&left) + width_of(&right) + 2);
    left.push(Span::raw("─".repeat(gap)));
    left.push(Span::raw(" "));
    left.extend(right);
    left.push(Span::raw(" "));
    Line::from(left)
}

/// Show the current mode and its shortcuts in the bottom border.
fn keys_line(app: &App, width: u16) -> Line<'static> {
    let room = usize::from(width.saturating_sub(2));
    let (mode, keys) = if app.command.is_some() {
        (" COMMAND ", " Enter run · Esc cancel ")
    } else if app.passing.is_some() {
        (" FORWARD ", " Enter select · Esc cancel ")
    } else if app.focus == Focus::Message {
        (" INSERT ", " Enter send · Esc normal ")
    } else {
        (" NORMAL ", " j/k move · i compose · : command · F1 help ")
    };
    let spare = room.saturating_sub(mode.width() + keys.width());
    Line::from(vec![
        Span::styled(mode, focused().reversed()),
        Span::raw(" ".repeat(spare)),
        Span::styled(keys, dim()),
    ])
}

/// The list: the groups, then the buddies, with a line between them where
/// there are both. A group is `#` and its name, in its own colour. A buddy is
/// their nickname, a dot, and the first eight characters of their code;
/// whoever is no buddy is a question mark and their code. What is unread is at
/// the right edge. The chosen one is one inverted line, and stays in view.
fn conversations(frame: &mut Frame, view: &mut View, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Conversations ")
        .border_style(
            if app.screen == Screen::Chat && app.focus == Focus::Conversations {
                focused()
            } else {
                Style::new()
            },
        );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let rows = usize::from(inner.height);
    if rows == 0 || app.places() == 0 {
        return;
    }
    let groups = app.groups.len();
    // The line between the groups and the buddies is a row of its own.
    let split = groups > 0 && app.places() > groups;
    let row_of = |place: usize| place + usize::from(split && place >= groups);
    let place_of = |row: usize| row - usize::from(split && row > groups);
    let last = app.places() + usize::from(split);
    let chosen = app.chosen_place().map_or(0, row_of);
    if chosen < view.list_top {
        view.list_top = chosen;
    }
    if chosen >= view.list_top + rows {
        view.list_top = chosen + 1 - rows;
    }
    let room = usize::from(inner.width);
    let unread = |unread: usize| {
        if unread > 0 {
            format!("({unread})")
        } else {
            String::new()
        }
    };
    let lines = (view.list_top..)
        .take(rows)
        .take_while(|row| *row < last)
        .map(|shown| {
            if split && shown == groups {
                return Line::styled("─".repeat(room), dim());
            }
            let place = place_of(shown);
            let selected = Some(place) == app.chosen_place();
            let marked = app.marked_at(place);
            match place.checked_sub(groups) {
                None => match app.groups.get(place) {
                    Some(group) => row(
                        vec![Span::styled(format!("# {}", group.name), group_look())],
                        group_look(),
                        &unread(group.unread),
                        selected,
                        marked,
                        room,
                    ),
                    None => Line::default(),
                },
                Some(at) => match app.conversations.get(at) {
                    Some(talk) => {
                        let badge = unread(talk.unread);
                        // A row both chosen and marked has a column less
                        // before its name.
                        let both = usize::from(selected && marked);
                        row(
                            list_name(talk, name_room(room, &badge).saturating_sub(both)),
                            warn(),
                            &badge,
                            selected,
                            marked,
                            room,
                        )
                    }
                    None => Line::default(),
                },
            }
        })
        .collect::<Vec<_>>();
    frame.render_widget(Paragraph::new(lines), inner);
}

/// A buddy as the list has them in `room` columns: their nickname, cut where
/// it must be so that the code after it stays. Whoever is no buddy, a question
/// mark and their code, in the colour of what is to be looked out for.
fn list_name(talk: &Conversation, room: usize) -> Vec<Span<'static>> {
    let code = id_prefix(&talk.id);
    let short = code.split_at(8).0;
    match &talk.name {
        Some(name) => {
            // A space, the dot, a space, and eight characters of code.
            let for_name = room.saturating_sub(short.width() + 3);
            if for_name == 0 {
                return vec![Span::styled(short.to_owned(), dim())];
            }
            vec![
                Span::raw(fitted(name, for_name)),
                Span::styled(format!(" · {short}"), dim()),
            ]
        }
        None => vec![Span::styled(
            match room >= code.width() + 2 {
                true => format!("? {code}"),
                false => format!("? {short}"),
            },
            warn(),
        )],
    }
}

/// One row of the list: the marker, the name cut to what fits beside the
/// badge, and the badge at the right edge. The marker is `>` on the chosen
/// row, `*` on one marked to send to as well, and `>*` where it is both. The
/// chosen row is one inverted line from its marker to the edge, so that it is
/// seen whatever colour the name is in; a name that does not fit is cut whole,
/// in `look`.
fn row(
    name: Vec<Span<'static>>,
    look: Style,
    badge: &str,
    selected: bool,
    marked: bool,
    room: usize,
) -> Line<'static> {
    // Two columns before the name; three where a row is both chosen and marked.
    let marker = match (selected, marked) {
        (true, true) => ">* ",
        (true, false) => "> ",
        (false, true) => "* ",
        (false, false) => "  ",
    };
    let for_name = name_room(room, badge).saturating_sub(marker.width() - 2);
    let name = if width_of(&name) <= for_name {
        name
    } else {
        let whole: String = name.iter().map(|span| span.content.to_string()).collect();
        vec![Span::styled(fitted(&whole, for_name), look)]
    };
    // What is left between the name and the badge, which is a space at least
    // beside a badge, and reaches the edge where there is none.
    let gap = room.saturating_sub(marker.width() + width_of(&name) + badge.width());
    let mut spans = vec![Span::styled(
        marker,
        if selected { Style::new() } else { mine() },
    )];
    spans.extend(name.into_iter().map(|span| {
        if selected {
            span.style(Style::new())
        } else {
            span
        }
    }));
    spans.push(Span::raw(" ".repeat(gap)));
    if !badge.is_empty() {
        spans.push(Span::styled(
            badge.to_owned(),
            if selected { Style::new() } else { warn() },
        ));
    }
    Line::from(spans).style(if selected {
        Style::new().reversed()
    } else {
        Style::new()
    })
}

/// What is left for a name in a row `room` wide: two for the marker, and the
/// badge with a space before it where there is one.
fn name_room(room: usize, badge: &str) -> usize {
    room.saturating_sub(2 + badge.width() + usize::from(!badge.is_empty()))
}

/// `text` as fits in `room` columns, whole characters at a time. What does not
/// fit is stood for by an ellipsis, which takes one of the columns.
fn fitted(text: &str, room: usize) -> String {
    if text.width() <= room {
        return text.to_owned();
    }
    let mut shown = String::new();
    let mut used = 0;
    for unit in text.graphemes(true) {
        let size = unit.width();
        if used + size + 1 > room {
            break;
        }
        shown.push_str(unit);
        used += size;
    }
    if room > 0 {
        shown.push('…');
    }
    shown
}

/// The message pane: what was said in the chosen group, or to the chosen
/// buddy, the newest at the bottom. Over it, what a group is, or what it means
/// that nobody has vouched for this identity: as many rows as it takes there,
/// and never more than half of the pane. While a message is being picked to
/// pass on, only the one looked at is shown.
fn messages(frame: &mut Frame, app: &App, area: Rect) {
    let group = app.chosen_group();
    let talk = app.chosen_conversation();
    let title = match (group, talk) {
        (Some(group), _) => {
            let mut spans = vec![
                Span::styled(format!(" # {}", group.name), group_look()),
                Span::styled(
                    format!(
                        " · {} ",
                        app.group_names(app.group_chosen.unwrap_or(0)).join(", ")
                    ),
                    dim(),
                ),
            ];
            let told = app.group_told_names(app.group_chosen.unwrap_or(0));
            if !told.is_empty() {
                spans.push(Span::styled(format!("· + {} ", told.join(", ")), warn()));
            }
            Line::from(spans)
        }
        (None, Some(talk)) => Line::from(match &talk.name {
            Some(name) => vec![
                Span::styled(format!(" {name}"), bold()),
                Span::styled(format!(" · {} ", id_prefix(&talk.id)), dim()),
            ],
            None => vec![Span::styled(
                format!(" ? not a buddy · {} ", id_prefix(&talk.id)),
                warn(),
            )],
        }),
        (None, None) => Line::from(Span::raw(" Messages ")),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .border_style(
            if app.screen == Screen::Chat && app.focus == Focus::Message {
                focused()
            } else {
                Style::new()
            },
        );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let mut over = match (group, talk) {
        (Some(group), _) => {
            let mut said = wrap(&[Span::styled(GROUPING, dim())], inner.width);
            if !group.kept {
                said.extend(wrap(&[Span::styled(TOLD_OF, warn())], inner.width));
            } else if !group.told.is_empty() {
                let told = wrap(
                    &[Span::styled(
                        format!(
                            "Its members say {} {} in this group: F4 takes {} in",
                            app.group_told_names(app.group_chosen.unwrap_or(0))
                                .join(", "),
                            if group.told.len() == 1 { "is" } else { "are" },
                            if group.told.len() == 1 {
                                "them"
                            } else {
                                "them all"
                            }
                        ),
                        warn(),
                    )],
                    inner.width,
                );
                said.extend(told);
            }
            said
        }
        (None, Some(talk)) if !talk.confirmed() => {
            wrap(&[Span::styled(UNCONFIRMED, warn())], inner.width)
        }
        _ => Vec::new(),
    };
    over.truncate(usize::from(inner.height) / 2);
    let entries = match &app.passing {
        Some(passing) if passing.quote.is_none() => {
            over.extend(wrap(
                &[Span::styled(
                    format!(
                        "Pass on · {} of {}",
                        app.here() - passing.back.min(app.here().saturating_sub(1)),
                        app.here()
                    ),
                    focused(),
                )],
                inner.width,
            ));
            app.looked_at(passing.back).into_iter().collect()
        }
        _ => app.chosen_said(),
    };
    let told = u16::try_from(over.len()).unwrap_or(u16::MAX);
    let rows = Layout::vertical([Constraint::Length(told), Constraint::Min(0)]).split(inner);
    if told > 0 {
        frame.render_widget(Paragraph::new(over), at(&rows, 0));
    }
    let pane = at(&rows, 1);
    frame.render_widget(
        Paragraph::new(window(
            said_rows(&entries, pane.width),
            pane.height,
            app.scrolled,
        )),
        pane,
    );
}

/// This client's own words, among the speakers.
const ME: usize = usize::MAX;

/// What is shown round a message: before it, whose words these are where they
/// are someone else's; after it, who else it went to.
fn around<'a>(said: &Said<'a>) -> Vec<Span<'a>> {
    let mut parts = vec![Span::raw(said.text)];
    if said.after.contains(['✗', '?', '·']) {
        parts.push(Span::styled(said.after.clone(), dim()));
    }
    if let Some(over) = &said.over {
        parts.push(Span::styled(over.clone(), dim()));
    }
    if let Some(under) = &said.under {
        parts.push(Span::styled(under.clone(), dim()));
    }
    parts
}

fn message_header(said: &Said<'_>, width: u16) -> Vec<Line<'static>> {
    let name_style = if said.mine {
        mine().bold()
    } else {
        tone(said.tone)
    };
    let status = said.after.split(" · ").next().unwrap_or("");
    let marker = status.chars().next();
    let status = match marker {
        Some('✗') if said.after.contains(" · ") => status,
        Some('✗') => "✗",
        Some('?') => "?",
        _ => status,
    };
    let status = fitted(status, 12);
    let name_room = usize::from(width).saturating_sub(8 + 3 + status.width());
    let mut head = vec![
        Span::styled(fitted(&said.who, name_room), name_style),
        Span::styled(format!(" | {}", said.time), dim()),
    ];
    if !status.is_empty() {
        head.push(Span::styled(" | ", dim()));
        let style = match marker {
            Some('✓') if said.after.contains(" · ") => warn(),
            Some('✓') => Style::new().fg(Color::Green),
            Some('✗') => Style::new().fg(Color::Red),
            _ => warn(),
        };
        head.push(Span::styled(status, style));
    }
    wrap(&head, width)
}

/// The rows of what was said: a blank row between one speaker and the next,
/// and every part of a message starting under the beginning of what it
/// continues, so that a message is seen to go on.
fn said_rows(entries: &[Said<'_>], width: u16) -> Vec<Line<'static>> {
    let mut rows: Vec<Line<'static>> = Vec::new();
    let mut before: Option<usize> = None;
    for said in entries {
        let speaker = if said.mine { ME } else { said.tone + 1 };
        if before.is_some_and(|before| before != speaker) {
            rows.push(Line::from(Vec::<Span<'static>>::new()));
        }
        before = Some(speaker);
        rows.extend(message_header(said, width));
        for part in around(said) {
            rows.extend(wrap(&[part], width));
        }
    }
    rows
}

/// How many columns `spans` take.
fn width_of(spans: &[Span<'_>]) -> usize {
    spans.iter().map(|span| span.content.width()).sum()
}

/// The newest rows of what was said, ending `scrolled` rows above the newest,
/// and always at the bottom of the pane: what is left over is blank above them,
/// so that the newest is next to what is typed.
fn window(rows: Vec<Line<'static>>, height: u16, scrolled: usize) -> Vec<Line<'static>> {
    if height == 0 {
        return Vec::new();
    }
    let height = usize::from(height);
    let skip = rows.len().saturating_sub(height + scrolled);
    let shown: Vec<Line<'static>> = rows.into_iter().skip(skip).take(height).collect();
    let mut all = vec![Line::default(); height - shown.len()];
    all.extend(shown);
    all
}

fn notice(frame: &mut Frame, app: &App, area: Rect) {
    // What is being done comes first, then the last thing worth a line, then
    // the way of the list, then what is most often pressed.
    let doing = match &app.passing {
        Some(passing) if passing.quote.is_none() => {
            Some("Up, Down look over the messages · Enter pass this one on · Esc cancel".to_owned())
        }
        Some(_) => Some(
            "Up, Down choose whom · Space mark more · Enter pass it on · Esc cancel".to_owned(),
        ),
        None => None,
    };
    let line = match doing.as_deref().or(app.notice.as_deref()) {
        Some(text) => Line::from(Span::styled(
            text,
            if doing.is_some() { focused() } else { warn() },
        )),
        None if !app.marked.is_empty() => {
            let to: Vec<String> = app
                .marked
                .iter()
                .map(|target| match target {
                    Target::Group(name) => format!("# {name}"),
                    Target::Talk(id) => app.named(id),
                })
                .collect();
            // Space marks in the list only: while typing, it is a space.
            let how = match app.focus == Focus::Message {
                true => "Enter sends to them too",
                false => "Space unmarks",
            };
            Line::from(Span::styled(
                format!("to {} as well · {how}", to.join(", ")),
                focused(),
            ))
        }
        None if app.places() == 0 => Line::from(Span::styled(
            "No conversations · :add to import a public key",
            dim(),
        )),
        None => Line::default(),
    };
    frame.render_widget(Paragraph::new(line), area);
}

/// What is being typed, with the cursor in it while it is being typed into.
fn typed_line<'a>(
    input: &'a crate::app::Input,
    prompt: &'static str,
    typing: bool,
    width: u16,
) -> (Line<'a>, u16) {
    let prompt = if typing { prompt } else { "  " };
    let mut spans = vec![Span::styled(prompt, if typing { focused() } else { dim() })];
    let (before, after) = input.parts();
    spans.push(Span::raw(before));
    let mut scroll = 0;
    if typing {
        let at = after.graphemes(true).next().unwrap_or(" ");
        let end = prompt.width() + before.width() + at.width().max(1);
        scroll = u16::try_from(end.saturating_sub(usize::from(width))).unwrap_or(u16::MAX);
        spans.push(Span::styled(at, Style::new().reversed()));
        spans.push(Span::raw(after.get(at.len()..).unwrap_or("")));
    } else {
        spans.push(Span::raw(after));
    }
    (Line::from(spans), scroll)
}

fn settings(frame: &mut Frame, app: &App, area: Rect) {
    // The eight fields and two lines of keys, and what the problem takes.
    let area = dialog(area, 80, 12, app.problem.as_deref());
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Settings ")
        .border_style(focused());
    let said = app
        .problem
        .as_deref()
        .map_or(0, |problem| lines(problem, area.width.saturating_sub(2)));
    let rows = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(2),
        Constraint::Length(said),
    ])
    .split(block.inner(area));
    frame.render_widget(block, area);

    let lines = Field::ALL
        .into_iter()
        .map(|field| {
            let chosen = field == app.field;
            let label = format!("{:<16}", field.label());
            let shown = app.shown_field(field);
            if chosen && app.editing {
                return Line::from(vec![
                    Span::raw(label),
                    Span::raw(shown.before),
                    Span::styled(
                        if shown.at.is_empty() {
                            " ".to_owned()
                        } else {
                            shown.at.clone()
                        },
                        Style::new().reversed(),
                    ),
                    Span::raw(shown.after),
                ]);
            }
            let value = shown.before + &shown.at + &shown.after;
            Line::from(vec![Span::raw(label), Span::raw(value)]).style(if chosen {
                Style::new().reversed()
            } else {
                Style::new()
            })
        })
        .collect::<Vec<_>>();
    frame.render_widget(Paragraph::new(lines), at(&rows, 0));
    text_block(
        frame,
        "Up/Down choose · Enter edit · Ctrl+S save and connect · Esc back",
        dim(),
        at(&rows, 1),
    );
    if let Some(problem) = &app.problem {
        text_block(frame, problem, Style::new().fg(Color::Red), at(&rows, 2));
    }
}

fn add(frame: &mut Frame, app: &App, area: Rect) {
    // What it says of the file, the line typed into, and room around.
    let area = dialog(area, 80, 5, Some(ADDING));
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Add a buddy ")
        .border_style(focused());
    let rows = Layout::vertical([
        Constraint::Length(area.height.saturating_sub(3)),
        Constraint::Length(1),
    ])
    .split(block.inner(area));
    frame.render_widget(block, area);
    text_block(frame, ADDING, dim(), at(&rows, 0));
    let (before, after) = app.add.parts();
    let mut after = after.chars();
    let mut spans = vec![Span::raw("file: "), Span::raw(before)];
    spans.push(Span::styled(
        after
            .next()
            .map(String::from)
            .unwrap_or_else(|| " ".to_owned()),
        Style::new().reversed(),
    ));
    spans.push(Span::raw(after.collect::<String>()));
    frame.render_widget(Line::from(spans), at(&rows, 1));
}

fn help(frame: &mut Frame, app: &App, area: Rect) {
    // Show the fingerprint and the modal commands first on short terminals.
    let width = area.width.min(96).saturating_sub(2);
    let mut lines = wrap(&[Span::styled(whose(app), dim())], width);
    let relay = app.relay_text();
    if !relay.is_empty() {
        lines.extend(wrap(
            &[Span::styled(format!("Relay  {relay}"), dim())],
            width,
        ));
    }
    if let Some(proxy) = app.proxy_text() {
        lines.extend(wrap(
            &[Span::styled(format!("Proxy  {proxy}"), dim())],
            width,
        ));
    }
    if let (_, Some(reason)) = app.link.words() {
        lines.extend(wrap(&[Span::styled(reason, link_style(&app.link))], width));
    }
    lines.push(Line::from(Vec::new()));
    lines.extend(
        KEYS.iter()
            .flat_map(|said| wrap(&[Span::raw(*said)], width)),
    );
    let height = u16::try_from(lines.len() + 2).unwrap_or(u16::MAX);
    let area = middle_within(area, 96, height, 0);
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Keys ")
        .border_style(focused());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    frame.render_widget(Paragraph::new(lines), inner);
}

/// Whose this is, for the help: the name, and the whole fingerprint, which is
/// what is compared out of band.
fn whose(app: &App) -> String {
    let mut said = String::from("me ");
    if let Some(name) = &app.me_name {
        said.push_str(name);
        said.push_str(" · ");
    }
    if app.me_whole.is_empty() {
        said.push_str("no key read yet");
    } else {
        said.push_str(&app.me_whole);
    }
    said
}

#[cfg(test)]
#[path = "ui_tests.rs"]
mod tests;
