//! The session on a task of its own, and what it has to say.
//!
//! One session runs at a time. Stopping one waits for it to let go of the
//! relay, so that the next one is not told that another connection has its
//! identity.

use std::future::pending;
use std::time::Duration;

use kard_client::{Command, Event, Finish, Policy, Session, SysRng};
use kard_core::IdentityId;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::app::Outgoing;
use crate::config::Settings;

/// Commands, and events, waiting between the screen and the session.
const WAITING: usize = 64;
/// How long stopping a session waits for it to let go of the relay.
const LETTING_GO: Duration = Duration::from_secs(3);

pub struct Link {
    task: Option<Task>,
}

struct Task {
    commands: mpsc::Sender<Command>,
    events: mpsc::Receiver<Event>,
    handle: JoinHandle<Finish>,
}

impl Link {
    /// No session.
    pub fn none() -> Self {
        Self { task: None }
    }

    /// Starts a session from `settings`. What comes back is the session, and
    /// the identity it proves.
    ///
    /// Needs a tokio runtime with IO, time and task spawning enabled.
    pub fn start(settings: &Settings) -> Result<(Self, IdentityId), String> {
        let (dial, identity) = settings.dial()?;
        let me = identity.id();
        let (commands, mut commands_in) = mpsc::channel(WAITING);
        let (events, events_in) = mpsc::channel(WAITING);
        let handle = tokio::spawn(async move {
            let mut rng = SysRng;
            let mut session = Session::new(identity, Policy::default());
            session
                .run(&dial, &mut commands_in, &events, &mut rng)
                .await
        });
        Ok((
            Self {
                task: Some(Task {
                    commands,
                    events: events_in,
                    handle,
                }),
            },
            me,
        ))
    }

    /// Hands a message to the session. `false` when there is none, or when it
    /// has more than it takes: the message was not handed over.
    pub fn send(&self, outgoing: &Outgoing) -> bool {
        let command = Command::Send {
            public: outgoing.public.clone(),
            text: outgoing.text.clone(),
            tag: outgoing.tag,
        };
        self.task
            .as_ref()
            .is_some_and(|task| task.commands.try_send(command).is_ok())
    }

    /// The next thing the session has to say. `None` when it has ended.
    pub async fn event(&mut self) -> Option<Event> {
        match &mut self.task {
            Some(task) => task.events.recv().await,
            None => pending().await,
        }
    }

    /// Waits for the session to end, and forgets it.
    pub async fn ended(&mut self) -> Finish {
        let finish = match &mut self.task {
            Some(task) => (&mut task.handle).await.unwrap_or(Finish::Left),
            None => Finish::Left,
        };
        self.task = None;
        finish
    }

    /// Ends the session, and waits for it to have let go of the relay.
    pub async fn stop(&mut self) {
        let Some(mut task) = self.task.take() else {
            return;
        };
        drop(task.commands);
        if tokio::time::timeout(LETTING_GO, &mut task.handle)
            .await
            .is_err()
        {
            task.handle.abort();
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.handle.abort();
        }
    }
}
