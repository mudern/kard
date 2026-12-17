//! The kard command line client.
//!
//! A private key is only ever in a file this program made, or in memory.
//! Nothing about a session is written anywhere: what is said is on the screen.
//!
//! `kard <file>` starts the terminal client, `kard-tui`, with a file of its
//! settings; that is another program, which has to be beside this one.

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kard_client::{Finish, Policy, Proxy, RelayDial, SysRng, keyfile};
use kard_core::{IdentityId, PublicIdentity, generate_identity, identity_id};
use tokio::sync::mpsc;

mod session;

#[cfg(test)]
mod test_support;

use session::{Out, Session};

/// The most read of one line of input. A message is at most 4096 bytes.
const LINE_MAX: u64 = 64 * 1024;

const USAGE: &str = "\
kard: public-key-addressed, end-to-end encrypted messages over a relay

  kard keygen --out <file.key>
      make an identity. The file is created 0600 and must not exist.
  kard export --key <file.key> --out <file.pub>
      write the public identity, in a text file meant to be given to others.
  kard id (--key <file.key> | --pub <file.pub>)
      print an identity's fingerprint: 64 hexadecimal characters.
  kard connect --key <file.key> [--token-file <file>] [--proxy <address> | --proxy-file <file>] <endpoint>
      talk over the relay at <endpoint>, such as wss://relay.example/v1/ws.
      --token-file holds a private relay's access token: one line, mode 0600.
      --proxy goes through a proxy, such as socks5://127.0.0.1:1080 or
      http://proxy.example:8080.
      --proxy-file holds a proxy's address in a file, one line, mode 0600,
      where it may carry a username and a password, as
      socks5://user:password@127.0.0.1:1080. On a command line it may not:
      other processes can read that.
  kard <file>
      talk in a terminal, as the one identity whose settings are in <file>:
      the relay, your key, a token file, a proxy, your buddies and your
      groups. It starts kard-tui, which has to be beside kard; in it, F2
      edits the file and F3 adds a buddy to it.

In a session: /send <file.pub> <message>, /help, /quit.
";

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
        let _ = report(USAGE);
        leave(0);
    }
    let command = match Command::parse(&args) {
        Ok(command) => command,
        Err(why) => {
            eprintln!("kard: {why}\n");
            eprint!("{USAGE}");
            leave(2);
        }
    };
    leave(match run(command).await {
        // A session that had to give up has already said why.
        Ok(Finish::Left) => 0,
        Ok(Finish::Failed) => 1,
        Err(why) => {
            eprintln!("kard: {why}");
            1
        }
    });
}

/// Ends the process with `code` (0 all is well, 1 something failed, 2 the
/// command line was not understood).
///
/// The process is ended here rather than by returning. The thread reading
/// standard input sits in `read` until another line comes, and has nothing
/// left to do once the session is over; returning would leave the runtime
/// waiting for it. Everything has been written and flushed by the time this
/// is called.
fn leave(code: i32) -> ! {
    std::process::exit(code)
}

#[derive(Debug)]
enum Command {
    Keygen {
        out: PathBuf,
    },
    Export {
        key: PathBuf,
        out: PathBuf,
    },
    Id {
        key: Option<PathBuf>,
        public: Option<PathBuf>,
    },
    Connect {
        key: PathBuf,
        token_file: Option<PathBuf>,
        /// `--proxy <address>`: a proxy's address, as `socks5://host:port` or
        /// `http://host:port`, without a login.
        proxy: Option<String>,
        /// `--proxy-file <file>`: a proxy's address in a private file, where
        /// it may have a login.
        proxy_file: Option<PathBuf>,
        endpoint: String,
    },
    /// The file of the terminal client's settings, which it is started with.
    Open {
        file: PathBuf,
    },
}

impl Command {
    fn parse(args: &[String]) -> Result<Self, String> {
        let Some((name, rest)) = args.split_first() else {
            return Err("no command given".to_owned());
        };
        let mut flags = Flags::new(rest)?;
        let command = match name.as_str() {
            "keygen" => {
                let out = PathBuf::from(flags.required("out")?);
                Self::Keygen { out }
            }
            "export" => {
                let key = PathBuf::from(flags.required("key")?);
                let out = PathBuf::from(flags.required("out")?);
                Self::Export { key, out }
            }
            "id" => {
                let key = flags.maybe("key")?.map(PathBuf::from);
                let public = flags.maybe("pub")?.map(PathBuf::from);
                Self::Id { key, public }
            }
            "connect" => {
                let key = PathBuf::from(flags.required("key")?);
                let token_file = flags.maybe("token-file")?.map(PathBuf::from);
                let proxy = flags.maybe("proxy")?.map(str::to_owned);
                let proxy_file = flags.maybe("proxy-file")?.map(PathBuf::from);
                let endpoint = flags.word()?.ok_or(
                    "connect needs the relay's address, such as wss://relay.example/v1/ws",
                )?;
                Self::Connect {
                    key,
                    token_file,
                    proxy,
                    proxy_file,
                    endpoint: endpoint.to_owned(),
                }
            }
            // One word that is no command, and is a file: the terminal
            // client's settings. A word that is no file is a mistyped command.
            other => {
                if !rest.is_empty() || !Path::new(other).is_file() {
                    return Err(format!("unknown command {other}"));
                }
                Self::Open {
                    file: PathBuf::from(other),
                }
            }
        };
        flags.done()?;
        Ok(command)
    }
}

/// The arguments after a command: `--name value` pairs, each at most once,
/// and single words.
struct Flags<'a> {
    args: &'a [String],
    /// Which arguments have been taken already.
    used: Vec<bool>,
}

// Indexing is allowed here: every index comes from walking `args`, so it is
// inside the slice by construction.
#[allow(clippy::indexing_slicing)]
impl<'a> Flags<'a> {
    fn new(args: &'a [String]) -> Result<Self, String> {
        let mut at = 0;
        while let Some(arg) = args.get(at) {
            if arg.starts_with("--") {
                match args.get(at + 1) {
                    None => return Err(format!("{arg} needs a value after it")),
                    Some(value) if value.starts_with("--") => {
                        return Err(format!("{arg} needs a value after it"));
                    }
                    Some(_) => {}
                }
                at += 2;
            } else {
                at += 1;
            }
        }
        Ok(Self {
            args,
            used: vec![false; args.len()],
        })
    }

    /// The value of `--name`, when it was given.
    fn maybe(&mut self, name: &str) -> Result<Option<&'a str>, String> {
        let flag = format!("--{name}");
        let mut found: Option<usize> = None;
        let mut at = 0;
        while at < self.args.len() {
            if !self.used[at] && self.args[at] == flag {
                if found.is_some() {
                    return Err(format!("{flag} is given more than once"));
                }
                found = Some(at);
            }
            at += if self.args[at].starts_with("--") {
                2
            } else {
                1
            };
        }
        let Some(at) = found else {
            return Ok(None);
        };
        self.used[at] = true;
        self.used[at + 1] = true;
        Ok(Some(self.args[at + 1].as_str()))
    }

    fn required(&mut self, name: &str) -> Result<&'a str, String> {
        self.maybe(name)?
            .ok_or_else(|| format!("--{name} is missing"))
    }

    /// The one word that is not a flag or a value, when there is one.
    fn word(&mut self) -> Result<Option<&'a str>, String> {
        let words = self.left();
        match words.as_slice() {
            [] => Ok(None),
            [one] => {
                let at = self
                    .args
                    .iter()
                    .position(|arg| arg.as_str() == *one)
                    .ok_or("internal error")?;
                self.used[at] = true;
                Ok(Some(self.args[at].as_str()))
            }
            _ => Err(format!("too many arguments: {}", words.join(" "))),
        }
    }

    /// Nothing may be left over.
    fn done(&self) -> Result<(), String> {
        let left = self.left();
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!("not understood: {}", left.join(" ")))
        }
    }

    /// What has not been taken.
    fn left(&self) -> Vec<&str> {
        self.args
            .iter()
            .zip(&self.used)
            .filter(|(_, used)| !**used)
            .map(|(arg, _)| arg.as_str())
            .collect()
    }
}

async fn run(command: Command) -> Result<Finish, String> {
    match command {
        Command::Keygen { out } => {
            let identity = generate_identity(&mut SysRng)
                .map_err(|error| format!("could not make an identity: {error}"))?;
            keyfile::write_key(&out, &identity)?;
            let _ = report(&wrote_line(&out, &identity.id()));
        }
        Command::Export { key, out } => {
            let identity = keyfile::read_key(&key)?;
            keyfile::write_public(&out, identity.public())?;
            let _ = report(&wrote_line(&out, &identity.id()));
        }
        Command::Id { key, public } => {
            let public = match (key, public) {
                (Some(key), None) => keyfile::read_key(&key)?.public().clone(),
                (None, Some(file)) => keyfile::read_public(&file)?,
                _ => return Err("id takes --key <file> or --pub <file>, one of them".to_owned()),
            };
            let _ = report(&id_line(&public));
        }
        Command::Connect {
            key,
            token_file,
            proxy,
            proxy_file,
            endpoint,
        } => return connect(key, token_file, proxy, proxy_file, endpoint).await,
        Command::Open { file } => return open(&file),
    }
    Ok(Finish::Left)
}

/// Starts the terminal client, `kard-tui`, with the settings in `file`. It is
/// looked for beside this program, where the build puts the two together. On
/// Unix this process becomes it, so that how it ends is how this ends;
/// elsewhere it is started and waited for.
fn open(file: &Path) -> Result<Finish, String> {
    let mut tui = std::env::current_exe()
        .map_err(|error| format!("could not find where kard itself is: {error}"))?;
    tui.set_file_name(format!("kard-tui{}", std::env::consts::EXE_SUFFIX));
    let shown = tui.display().to_string();
    let mut command = std::process::Command::new(&tui);
    command.arg(file);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // It does not return, unless kard-tui could not be started.
        let error = command.exec();
        Err(format!(
            "could not start kard-tui at {shown}, which kard <file> needs: {error}"
        ))
    }
    #[cfg(not(unix))]
    {
        let status = command
            .status()
            .map_err(|error| format!("could not start kard-tui at {shown}: {error}"))?;
        Ok(match status.success() {
            true => Finish::Left,
            false => Finish::Failed,
        })
    }
}

async fn connect(
    key: PathBuf,
    token_file: Option<PathBuf>,
    proxy: Option<String>,
    proxy_file: Option<PathBuf>,
    endpoint: String,
) -> Result<Finish, String> {
    let identity = Arc::new(keyfile::read_key(&key)?);
    let proxy = proxy_of(proxy.as_deref(), proxy_file.as_deref())?;
    let dial = RelayDial::configured(
        Arc::clone(&identity),
        &endpoint,
        token_file.as_deref(),
        proxy.as_ref(),
    )?;

    let (lines, mut lines_in) = mpsc::channel::<String>(1);
    let (said, said_in) = mpsc::channel::<Out>(16);
    let printer = tokio::spawn(print(said_in));
    read_input(lines);

    let mut rng = SysRng;
    let finish = Session::new(identity, Policy::default())
        .run(&dial, &mut lines_in, &said, &mut rng)
        .await;
    drop(said);
    let _ = printer.await;
    Ok(finish)
}

/// The proxy a connection goes through, from `--proxy` or from `--proxy-file`.
/// One of them, or neither: both at once is not a choice.
fn proxy_of(proxy: Option<&str>, proxy_file: Option<&Path>) -> Result<Option<Proxy>, String> {
    match (proxy, proxy_file) {
        (Some(address), None) => Ok(Some(without_login(Proxy::parse(address)?)?)),
        (None, Some(file)) => Ok(Some(Proxy::parse(&keyfile::read_private_line(file)?)?)),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => {
            Err("--proxy and --proxy-file say the same thing twice: one of them".to_owned())
        }
    }
}

/// A proxy as it may be given on a command line: without a username and a
/// password. The shell keeps what is typed there, and so does every process
/// listing. A proxy that needs a login has its address written in a private
/// file, given as `--proxy-file`; `kard-tui` keeps one in its settings.
fn without_login(proxy: Proxy) -> Result<Proxy, String> {
    if proxy.login().is_some() {
        return Err(format!(
            "the proxy {proxy} was given a username and password, which may not be written on a \
             command line; put the address in a 0600 file and give that as --proxy-file"
        ));
    }
    Ok(proxy)
}

/// Lines of standard input, read where blocking is allowed. The thread stays
/// in `read` until the next line or the end; the process ends when the session
/// does.
fn read_input(lines: mpsc::Sender<String>) {
    tokio::task::spawn_blocking(move || {
        let mut input = std::io::stdin().lock();
        loop {
            let mut line = Vec::new();
            let Ok(read) = (&mut input).take(LINE_MAX).read_until(b'\n', &mut line) else {
                return;
            };
            // The end of the input is the same as leaving.
            if read == 0 {
                return;
            }
            // A line past the limit is cut, and the rest of it dropped.
            if read as u64 == LINE_MAX && line.last() != Some(&b'\n') {
                let _ = input.read_until(b'\n', &mut Vec::new());
            }
            while line
                .last()
                .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
            {
                line.pop();
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            if lines.blocking_send(text).is_err() {
                return;
            }
        }
    });
}

/// Puts what the session says on standard output as it says it. A prompt is
/// only for someone who can type.
async fn print(mut said: mpsc::Receiver<Out>) {
    let interactive = std::io::stdin().is_terminal();
    while let Some(what) = said.recv().await {
        let text = match what {
            Out::Line(text) => text + "\n",
            Out::Prompt if interactive => "> ".to_owned(),
            Out::Prompt => continue,
        };
        // Locked for one line at a time: nothing else writes here.
        if report(&text).is_err() {
            return;
        }
    }
}

/// What `keygen` and `export` end with: the file, and whose identity is in
/// it. One line, ended.
fn wrote_line(out: &Path, id: &IdentityId) -> String {
    format!("wrote {} for identity {}\n", out.display(), id.to_hex())
}

/// What `id` prints: the fingerprint, as one line and nothing else.
fn id_line(public: &PublicIdentity) -> String {
    format!("{}\n", identity_id(public).to_hex())
}

/// Writes one thing to standard output, and says if that failed.
fn report(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
