//! kard-tui: kard in a terminal.
//!
//! One identity, one relay, and the conversations that come of it. What is
//! shown is kept in memory only ([`app`]). What is configured is one file that
//! only its owner can read ([`config`]): the relay, the key, the proxy, the
//! buddies and the groups, a proxy's password among them.

mod app;
mod config;
mod link;
mod note;
mod ui;

#[cfg(test)]
mod test_support;

use std::io::{IsTerminal, Stdout, stdout};
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste, Event, EventStream};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use futures_util::StreamExt;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::time::MissedTickBehavior;

use crate::app::{App, Connection};
use crate::config::Settings;
use crate::link::Link;

const USAGE: &str = "\
kard-tui: kard in a terminal

  kard-tui [<file>] [--config <file>]
      talk over a relay in a terminal, as the one identity <file> describes: the
      relay, your key, a token file, a proxy, your buddies and your groups.
      Without <file>, uses the default configuration directory.
      `kard <file>` starts this the same way.

The terminal needs at least 64 columns and 14 rows. Ctrl+C leaves.
";

/// How often the screen is drawn when nothing else happens: enough for a wait
/// that is counted down to look right.
const TICK: Duration = Duration::from_millis(250);

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if args
        .first()
        .is_some_and(|arg| arg == "help" || arg == "--help" || arg == "-h")
    {
        println!("{USAGE}");
        leave(0);
    }
    let file = match config_file(&args) {
        Ok(file) => file,
        Err(why) => {
            eprintln!("kard-tui: {why}\n");
            eprint!("{USAGE}");
            leave(2);
        }
    };
    if !stdout().is_terminal() || !std::io::stdin().is_terminal() {
        eprintln!("kard-tui: needs a terminal on both standard input and standard output");
        leave(2);
    }
    // Whatever happens from here, the terminal is left as it was found.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore();
        hook(info);
    }));
    leave(match run(file).await {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("kard-tui: {why}");
            1
        }
    });
}

/// Ends the process with `code` (0 all is well, 1 something failed, 2 there
/// is nothing to run on, or the arguments were not understood).
fn leave(code: i32) -> ! {
    std::process::exit(code)
}

/// The file of settings: `--config <file>`, or the file on its own. At most
/// one of them, and nothing else.
fn config_file(args: &[String]) -> Result<Option<PathBuf>, String> {
    let more_than_one =
        || "one file of settings at most: --config <file>, or the file on its own".to_owned();
    let mut file: Option<PathBuf> = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if file.is_some() {
            return Err(more_than_one());
        }
        if arg == "--config" {
            let path = rest.next().ok_or("--config needs a file after it")?;
            if path.starts_with("--") {
                return Err("--config needs a file after it".to_owned());
            }
            file = Some(PathBuf::from(path));
            continue;
        }
        if arg.starts_with("--") {
            return Err(format!("not understood: {arg}"));
        }
        file = Some(PathBuf::from(arg));
    }
    Ok(file)
}

async fn run(file: Option<PathBuf>) -> Result<(), String> {
    let file = match file {
        Some(file) => file,
        None => Settings::default_file()?,
    };
    // Settings that cannot be read are no reason to stop: the settings
    // screen is where they are put right.
    let (settings, problem) = match Settings::load(&file) {
        Ok(settings) => (settings, None),
        Err(why) => (Settings::empty_at(&file), Some(why)),
    };
    let mut app = App::new(settings, file);
    let mut terminal = enter()?;
    let outcome = drive(&mut terminal, &mut app, problem).await;
    restore();
    // The first frame hid the cursor, the screen drawing where it is. ratatui
    // would show it again when `terminal` is dropped: here instead, which is
    // after the terminal was given back, and once.
    let _ = terminal.show_cursor();
    outcome
}

/// Raw mode, the alternate screen, and pastes as such.
fn enter() -> Result<Terminal<CrosstermBackend<Stdout>>, String> {
    enable_raw_mode().map_err(|error| format!("could not take over the terminal: {error}"))?;
    if let Err(error) = execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste) {
        restore();
        return Err(format!("could not draw on the terminal: {error}"));
    }
    Terminal::new(CrosstermBackend::new(stdout())).map_err(|error| {
        restore();
        format!("could not draw on the terminal: {error}")
    })
}

/// The terminal as it was found, but for the cursor, which [`run`] shows
/// again: it is ratatui that hid it, and it would show it once more when
/// dropped, were that done here.
fn restore() {
    let _ = disable_raw_mode();
    let _ = execute!(stdout(), LeaveAlternateScreen, DisableBracketedPaste);
}

async fn drive(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
    problem: Option<String>,
) -> Result<(), String> {
    let mut link = Link::none();
    let mut view = ui::View::new();
    let mut keys = EventStream::new();
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // The first tick of an interval is at once.
    ticker.tick().await;

    match problem {
        Some(why) => app.open_settings(&why),
        None => connect(&mut link, app).await,
    }
    loop {
        terminal
            .draw(|frame| ui::draw(frame, &mut view, app))
            .map_err(|error| format!("could not draw: {error}"))?;
        if app.quit {
            break;
        }
        tokio::select! {
            event = keys.next() => {
                let event = event
                    .ok_or("the terminal has nothing more to give")?
                    .map_err(|error| format!("could not read the terminal: {error}"))?;
                typed(app, &link, event);
            }
            event = link.event() => {
                if let Some(event) = event {
                    app.on_event(event);
                } else {
                    // The session gave up: its last event said why.
                    link.ended().await;
                }
            }
            _ = ticker.tick() => {}
        }
        if app.reconnect {
            app.reconnect = false;
            connect(&mut link, app).await;
        }
    }
    link.stop().await;
    Ok(())
}

/// Makes a session from the settings as they are, ending any that was there.
async fn connect(link: &mut Link, app: &mut App) {
    link.stop().await;
    match Link::start(&app.settings) {
        Ok((started, me)) => {
            *link = started;
            app.on_session_started(me);
        }
        Err(why) => {
            // Nothing to connect with: the settings screen says what.
            *link = Link::none();
            app.link = Connection::Off;
            app.open_settings(&why);
        }
    }
}

/// One thing the terminal did.
fn typed(app: &mut App, link: &Link, event: Event) {
    match event {
        Event::Key(key) => {
            // One message to a buddy, one for each member of a group.
            for outgoing in app.on_key(key) {
                if !link.send(&outgoing) {
                    app.not_taken(outgoing.tag);
                }
            }
        }
        Event::Paste(text) => app.on_paste(text),
        Event::Resize(_, _) | Event::FocusGained | Event::FocusLost | Event::Mouse(_) => {}
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
