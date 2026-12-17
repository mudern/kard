//! A `kard connect` session: one identity, one relay, lines in, lines out.
//!
//! The work is [`kard_client::Session`]'s. This is the command line's way of
//! showing it, as one line for each thing that happens. What is kept here is
//! kept for showing only: which senders have been sent to through which public
//! identity file, which it reads each time. No history is kept: what is shown
//! is on the screen and nowhere else, and what cannot be sent now is not sent
//! later.
//!
//! Everything dynamic that is shown goes through [`printable`], which makes it
//! safe for a terminal first. Message content is made printable on its own, so
//! that it is always exactly one line.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kard_client::display::{id_prefix, printable};
use kard_client::session::Dial;
use kard_client::{Again, Command, Event, Finish, NotSent, Outcome, Policy, Transport, keyfile};
use kard_core::{IdentityId, MAX_CONTENT_LEN, SecretIdentity, identity_id};
use rand_core::TryCryptoRng;
use tokio::sync::mpsc;

/// Commands waiting for the session's attention.
const WAITING: usize = 16;

const HELP: &[&str] = &[
    "/send <file.pub> <message>   seal the message for that public identity and hand it to the relay",
    "/quit                         leave (also /exit, or the end of the input)",
    "Messages are shown as < [who id-prefix]. \"unconfirmed\" means no public identity file was used",
    "for that sender in this session; the id is only what the sender says it is. Compare",
    "fingerprints out of band: `kard id --key <file.key>` prints yours, `kard id --pub <file.pub>` another's.",
];

/// Who the user has sent to, by identity id: the name of the public identity
/// file they used.
type Contacts = HashMap<IdentityId, String>;

/// The messages whose outcome is not in yet, by the tag each was given: who
/// they are for, and the name of the file they were addressed by.
type Sending = HashMap<u64, (IdentityId, String)>;

/// What a session has to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// One line, already made printable.
    Line(String),
    /// It is ready for the next line of input.
    Prompt,
}

/// One identity talking over one relay, through lines.
pub struct Session<T: Transport + Send + Sync + 'static> {
    /// The session that does the work.
    talking: kard_client::Session<T>,
    contacts: Contacts,
    sending: Sending,
    next_tag: u64,
}

impl<T: Transport + Send + Sync + 'static> Session<T> {
    pub fn new(identity: Arc<SecretIdentity>, policy: Policy) -> Self {
        Self {
            talking: kard_client::Session::new(identity, policy),
            contacts: Contacts::new(),
            sending: Sending::new(),
            next_tag: 0,
        }
    }

    /// Runs until the input is over, the user leaves, or going on is pointless.
    ///
    /// Lines of `input` that are not commands are answered with a hint. A
    /// connection that is lost is made again after a wait that grows; nothing
    /// is ever sent again.
    pub async fn run<D, R>(
        &mut self,
        dial: &D,
        input: &mut mpsc::Receiver<String>,
        output: &mpsc::Sender<Out>,
        rng: &mut R,
    ) -> Finish
    where
        D: Dial<Connection = T>,
        R: TryCryptoRng,
    {
        // Taken apart field by field: the session below holds its own for as
        // long as it runs, and the rest is this one's to keep.
        let Self {
            talking,
            contacts,
            sending,
            next_tag,
        } = self;
        let (commands, mut commands_in) = mpsc::channel::<Command>(WAITING);
        let (events, mut events_in) = mpsc::channel::<Event>(WAITING);
        let mut running = std::pin::pin!(talking.run(dial, &mut commands_in, &events, rng));
        loop {
            tokio::select! {
                finish = &mut running => {
                    // What was said before the session ended is said still.
                    while let Ok(event) = events_in.try_recv() {
                        Self::on_event(contacts, sending, event, output).await;
                    }
                    return finish;
                }
                line = input.recv() => {
                    // The input is over: the same as leaving.
                    let Some(line) = line else { break; };
                    if Self::on_line(sending, next_tag, &line, &commands, output).await {
                        break;
                    }
                }
                // Cannot happen while `events` holds a sender.
                Some(event) = events_in.recv() => {
                    Self::on_event(contacts, sending, event, output).await;
                }
            }
        }
        // Leaving politely. The session ends when its commands are over, and
        // tells the relay at once; what it still has to say on the way out is
        // not waited for.
        drop(commands);
        events_in.close();
        running.await
    }

    /// One line of input. `true` when the session is over.
    async fn on_line(
        sending: &mut Sending,
        next_tag: &mut u64,
        line: &str,
        commands: &mpsc::Sender<Command>,
        output: &mpsc::Sender<Out>,
    ) -> bool {
        let mut words = line.trim_start().splitn(3, ' ');
        let command = words.next().unwrap_or("");
        match command {
            "" => {}
            "/quit" | "/exit" => return true,
            "/help" => {
                for line in HELP {
                    say(output, line).await;
                }
            }
            "/send" => {
                let (file, text) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
                if file.is_empty() || text.is_empty() {
                    say(output, HELP.first().copied().unwrap_or("")).await;
                } else {
                    match keyfile::read_public(Path::new(file)) {
                        Err(why) => say(output, format!("not sent, {why}")).await,
                        Ok(public) => {
                            let tag = *next_tag;
                            *next_tag += 1;
                            sending.insert(tag, (identity_id(&public), name_of(file)));
                            let _ = commands
                                .send(Command::Send {
                                    public,
                                    text: text.to_owned(),
                                    tag,
                                })
                                .await;
                            // The session says what became of it, and when it
                            // has settled. Until then there is nothing to add.
                            return false;
                        }
                    }
                }
            }
            other => {
                say(
                    output,
                    format!("{other}: not a command. /help lists the commands."),
                )
                .await;
            }
        }
        // What was typed used the prompt up, whether or not anything was said.
        let _ = output.send(Out::Prompt).await;
        false
    }

    /// One thing the session has to say, as lines.
    async fn on_event(
        contacts: &mut Contacts,
        sending: &mut Sending,
        event: Event,
        output: &mpsc::Sender<Out>,
    ) {
        match event {
            Event::Connected => say(output, "connected").await,
            Event::NotConnected { reason, again } => match again {
                Again::After(wait) => {
                    say(
                        output,
                        format!(
                            "could not connect: {reason}; trying again in {}",
                            wait_text(wait)
                        ),
                    )
                    .await;
                }
                Again::Never(why) => {
                    say(
                        output,
                        format!("could not connect: {reason}; not trying again: {why}"),
                    )
                    .await;
                }
            },
            Event::Disconnected { reason, again } => match again {
                Again::After(wait) => {
                    say(
                        output,
                        format!(
                            "disconnected ({reason}); trying again in {}",
                            wait_text(wait)
                        ),
                    )
                    .await;
                }
                Again::Never(why) => {
                    say(
                        output,
                        format!("disconnected ({reason}); not trying again: {why}"),
                    )
                    .await;
                }
            },
            Event::Sent { tag, outcome, .. } => {
                // Sent to through a public identity file: from now on that
                // sender goes by the file's name.
                if let Some((who, name)) = sending.remove(&tag) {
                    contacts.insert(who, name);
                }
                let text = match outcome {
                    Outcome::Forwarded => "forwarded (not delivery-confirmed)".to_owned(),
                    Outcome::Unreachable => {
                        "unreachable (no connection is authenticated as that identity; nothing is queued)"
                            .to_owned()
                    }
                    Outcome::Congested => {
                        "congested (a relay limit was reached; not forwarded)".to_owned()
                    }
                    Outcome::Unknown => {
                        "unknown (the relay did not answer; it may have been delivered)".to_owned()
                    }
                    Outcome::Failed(error) => format!("unknown ({error}); not resent"),
                };
                say(output, text).await;
            }
            Event::NotSent { tag, why, .. } => {
                sending.remove(&tag);
                let text = match why {
                    NotSent::NotConnected => {
                        "unreachable (not connected; nothing was sent)".to_owned()
                    }
                    NotSent::TooLarge { len } => format!(
                        "not sent: the message is {len} bytes, and the limit is {MAX_CONTENT_LEN}"
                    ),
                    NotSent::Sealing(error) => format!("not sent: {error}"),
                };
                say(output, text).await;
            }
            Event::Received { from, content, .. } => {
                let prefix = id_prefix(&from);
                let who = match contacts.get(&from) {
                    // Sent to from this session, through a public identity file.
                    Some(name) => format!("{name} {prefix}"),
                    None => format!("unconfirmed {prefix}"),
                };
                let head = printable(format!("< [{who}] ").as_bytes());
                let _ = output.send(Out::Line(head + &printable(&content))).await;
            }
            Event::Unopenable => {
                say(
                    output,
                    "a packet arrived that does not open for this identity; not shown",
                )
                .await;
            }
            Event::OverTheLimit { per_second } => {
                say(
                    output,
                    format!(
                        "packets are arriving faster than {per_second} a second; the rest are dropped"
                    ),
                )
                .await;
            }
            Event::Dropped { count } => {
                say(output, format!("dropped {count} packets over the limit")).await;
            }
            Event::Settled => {
                let _ = output.send(Out::Prompt).await;
            }
        }
    }
}

/// Says one line, made printable.
async fn say(output: &mpsc::Sender<Out>, text: impl AsRef<str>) {
    let line = printable(text.as_ref().as_bytes());
    let _ = output.send(Out::Line(line)).await;
}

/// The name a public identity file goes by: its file name without `.pub`.
fn name_of(file: &str) -> String {
    Path::new(file)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(file)
        .to_owned()
}

/// A wait for people: "750 ms", "3 s", "2.500 s".
fn wait_text(wait: Duration) -> String {
    let millis = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
    if millis < 1000 {
        format!("{millis} ms")
    } else if millis % 1000 == 0 {
        format!("{} s", millis / 1000)
    } else {
        format!("{}.{:03} s", millis / 1000, millis % 1000)
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
